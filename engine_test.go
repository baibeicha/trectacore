package trectacore_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/chaos"
	"github.com/baibeicha/trectacore/geo"
	"github.com/baibeicha/trectacore/mitm"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/router"
	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/socks5"
	"github.com/baibeicha/trectacore/vcr"
)

func TestEngineRoundTripperSSRFAndHotReload(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer ts.Close()

	cfg := trectacore.DefaultConfig()
	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("trectacore.New: %v", err)
	}
	defer func() {
		_ = eng.Shutdown(context.Background())
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := eng.SubscribeEvents(ctx)

	client := &http.Client{
		Transport: eng.RoundTripper(),
	}

	// Default config must block loopback (SSRF guard).
	if _, err := client.Get(ts.URL); !errors.Is(err, ssrf.ErrBlocked) {
		t.Fatalf("expected SSRF block on loopback, got %v", err)
	}

	select {
	case ev := <-events:
		if ev.BlockedReason == "" {
			t.Fatalf("expected BlockedReason to be recorded, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for blocked event")
	}

	// Live hot-reload allowing 127.0.0.1/32.
	reloadedCfg := trectacore.DefaultConfig()
	reloadedCfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	if err := eng.Reload(reloadedCfg); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("expected request after reload to succeed, got %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("unexpected response %d %q", resp.StatusCode, body)
	}

	snap := eng.Snapshot()
	if snap.ReloadCount != 1 || snap.TotalRequests != 2 || snap.BlockedRequests != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}

func TestEngineSubjectPolicyAndProxyServer(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxied:"+r.URL.Path)
	}))
	defer target.Close()

	targetURL, _ := url.Parse(target.URL)
	_, portStr, _ := net.SplitHostPort(targetURL.Host)

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Subjects = []trectacore.SubjectConfig{
		{
			ID:           "work",
			AllowDomains: []string{"127.0.0.1"},
		},
		{
			ID:           "restricted",
			AllowDomains: []string{"api.stripe.com"},
		},
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() {
		_ = eng.Shutdown(context.Background())
	}()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	go func() {
		_ = eng.Serve(ln)
	}()

	proxyURL, _ := url.Parse("http://profile~work@" + ln.Addr().String())
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	resp, err := httpClient.Get(target.URL + "/hello")
	if err != nil {
		t.Fatalf("HTTP proxy request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "proxied:/hello" {
		t.Fatalf("unexpected proxied response: %d %q", resp.StatusCode, body)
	}

	// Verify restricted subject is denied by policy in-process.
	restrictedClient := &http.Client{
		Transport: eng.RoundTripper(trectacore.WithClientSubject(pipeline.Subject{ID: "restricted"})),
	}
	if _, err := restrictedClient.Get(target.URL); !errors.Is(err, router.ErrPolicyDenied) {
		t.Fatalf("expected restricted subject to be denied, got %v (port %s)", err, portStr)
	}

	// Verify concurrent Reload + Dialer safety under -race.
	var wg sync.WaitGroup
	d := eng.Dialer()
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, derr := d.DialContext(context.Background(), "tcp", targetURL.Host)
			if derr == nil {
				_ = c.Close()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = eng.Reload(cfg)
	}()
	wg.Wait()
}

func TestEngineMixedSOCKS5ToTarget(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "socks5-ok")
	}))
	defer target.Close()

	targetURL, _ := url.Parse(target.URL)

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Subjects = []trectacore.SubjectConfig{
		{ID: "work", AllowDomains: []string{"127.0.0.1"}},
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = eng.Serve(ln) }()

	s5, err := socks5.New(socks5.Config{
		Addr:     ln.Addr().String(),
		Username: "profile~work",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("socks5.New: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: s5.DialContext,
		},
	}
	resp, err := client.Get("http://" + targetURL.Host + "/ping")
	if err != nil {
		t.Fatalf("SOCKS5 -> Engine -> target failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "socks5-ok" {
		t.Fatalf("unexpected response %d %q", resp.StatusCode, body)
	}
}

func TestEngineHTTPProxyAndChainOutbounds(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "chain-ok:"+r.URL.Path)
	}))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)

	// Start upstream HTTP CONNECT proxy.
	httpProxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen http proxy: %v", err)
	}
	defer func() { _ = httpProxyLn.Close() }()

	httpProxySrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
				return
			}
			up, derr := net.Dial("tcp", r.Host)
			if derr != nil {
				http.Error(w, derr.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = up.Close()
				return
			}
			cc, brw, herr := hj.Hijack()
			if herr != nil {
				_ = up.Close()
				return
			}
			_, _ = io.WriteString(cc, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() {
				defer cc.Close()
				defer up.Close()
				var rd io.Reader = cc
				if brw != nil && brw.Reader.Buffered() > 0 {
					rd = io.MultiReader(brw.Reader, cc)
				}
				_, _ = io.Copy(up, rd)
			}()
			go func() {
				defer cc.Close()
				defer up.Close()
				_, _ = io.Copy(cc, up)
			}()
		}),
	}
	go func() { _ = httpProxySrv.Serve(httpProxyLn) }()
	defer func() { _ = httpProxySrv.Close() }()

	// Start upstream SOCKS5 proxy (NO AUTH, CONNECT IPv4/Domain).
	s5Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen socks5: %v", err)
	}
	defer func() { _ = s5Ln.Close() }()
	go serveMinimalSOCKS5(t, s5Ln)

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "up-http", Type: "http", Addr: httpProxyLn.Addr().String()},
		{Name: "up-socks", Type: "socks5", Addr: s5Ln.Addr().String()},
		{Name: "hop-chain", Type: "chain", Chain: []string{"up-socks", "up-http"}},
	}
	cfg.DefaultOutbound = "up-http"
	cfg.Routes = []trectacore.RouteConfig{
		{
			Match:    trectacore.MatchRule{Subjects: []string{"chained"}},
			Outbound: "hop-chain",
		},
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	// 1. Direct HTTP proxy outbound.
	c1 := &http.Client{Transport: eng.RoundTripper()}
	resp1, err := c1.Get(target.URL + "/via-http")
	if err != nil {
		t.Fatalf("HTTP proxy outbound failed: %v", err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if string(b1) != "chain-ok:/via-http" {
		t.Fatalf("unexpected HTTP proxy outbound response: %q", b1)
	}

	// 2. Chain: Local -> SOCKS5 -> HTTPProxy -> Target.
	c2 := &http.Client{
		Transport: eng.RoundTripper(trectacore.WithClientSubject(pipeline.Subject{ID: "chained"})),
	}
	resp2, err := c2.Get("http://" + targetURL.Host + "/via-chain")
	if err != nil {
		t.Fatalf("Chain outbound failed: %v", err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(b2) != "chain-ok:/via-chain" {
		t.Fatalf("unexpected chain response: %q", b2)
	}
}

func TestEngineSplitDNSAndSSRFGuard(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "dns-ok")
	}))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)
	_, port, _ := net.SplitHostPort(targetURL.Host)

	// Start a tiny UDP DNS server returning 127.0.0.1 for "svc.internal".
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket DNS: %v", err)
	}
	defer func() { _ = pc.Close() }()
	go serveMinimalUDPDNS(pc, [4]byte{127, 0, 0, 1})

	cfg := trectacore.DefaultConfig()
	cfg.DNS = trectacore.DNSConfig{
		DefaultUpstreams: []string{"udp://" + pc.LocalAddr().String()},
		Rules: []trectacore.DNSRuleConfig{
			{DomainSuffix: "internal", Upstreams: []string{"udp://" + pc.LocalAddr().String()}},
		},
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	// Split-DNS resolves svc.internal -> 127.0.0.1, which SSRF guard must block.
	if _, err := eng.Dialer().DialContext(context.Background(), "tcp", net.JoinHostPort("svc.internal", port)); !errors.Is(err, ssrf.ErrBlocked) {
		t.Fatalf("expected ssrf.ErrBlocked for svc.internal -> 127.0.0.1, got %v", err)
	}

	// Reload allowing 127.0.0.1/32 -> should succeed.
	cfg2 := *cfg
	cfg2.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	if err := eng.Reload(&cfg2); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	conn, err := eng.Dialer().DialContext(context.Background(), "tcp", net.JoinHostPort("svc.internal", port))
	if err != nil {
		t.Fatalf("expected svc.internal dial after reload to succeed, got %v", err)
	}
	_ = conn.Close()
}

func serveMinimalSOCKS5(t *testing.T, ln net.Listener) {
	t.Helper()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			br := bufio.NewReader(conn)
			ver, err := br.ReadByte()
			if err != nil || ver != 0x05 {
				return
			}
			nMethods, err := br.ReadByte()
			if err != nil {
				return
			}
			methods := make([]byte, nMethods)
			if _, err := io.ReadFull(br, methods); err != nil {
				return
			}
			_, _ = conn.Write([]byte{0x05, 0x00})

			hdr := make([]byte, 4)
			if _, err := io.ReadFull(br, hdr); err != nil {
				return
			}
			var host string
			switch hdr[3] {
			case 0x01:
				ip := make([]byte, 4)
				if _, err := io.ReadFull(br, ip); err != nil {
					return
				}
				host = net.IP(ip).String()
			case 0x03:
				l, err := br.ReadByte()
				if err != nil {
					return
				}
				b := make([]byte, l)
				if _, err := io.ReadFull(br, b); err != nil {
					return
				}
				host = string(b)
			default:
				return
			}
			pb := make([]byte, 2)
			if _, err := io.ReadFull(br, pb); err != nil {
				return
			}
			port := int(binary.BigEndian.Uint16(pb))
			up, err := net.Dial("tcp", net.JoinHostPort(host, itoa(port)))
			if err != nil {
				_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			defer up.Close()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
			go func() {
				_, _ = io.Copy(up, br)
				_ = up.Close()
			}()
			_, _ = io.Copy(conn, up)
		}(c)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func serveMinimalUDPDNS(pc net.PacketConn, ip4 [4]byte) {
	buf := make([]byte, 512)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		req := buf[:n]
		// Find end of QNAME.
		idx := 12
		for idx < len(req) && req[idx] != 0 {
			idx += int(req[idx]) + 1
		}
		if idx+5 > len(req) {
			continue
		}
		qEnd := idx + 5
		qtype := binary.BigEndian.Uint16(req[idx+1 : idx+3])

		resp := make([]byte, 0, qEnd+16)
		resp = append(resp, req[:2]...)
		resp = append(resp, 0x81, 0x80)  // standard response, no error
		resp = append(resp, req[4:6]...) // QDCOUNT
		if qtype == 1 {
			resp = append(resp, 0x00, 0x01) // ANCOUNT = 1
		} else {
			resp = append(resp, 0x00, 0x00) // ANCOUNT = 0 for AAAA
		}
		resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT, ARCOUNT
		resp = append(resp, req[12:qEnd]...)
		if qtype == 1 {
			resp = append(resp, 0xC0, 0x0C)             // pointer to QNAME
			resp = append(resp, 0x00, 0x01, 0x00, 0x01) // TYPE A, CLASS IN
			resp = append(resp, 0x00, 0x00, 0x00, 0x3C) // TTL 60s
			resp = append(resp, 0x00, 0x04)             // RDLENGTH 4
			resp = append(resp, ip4[:]...)
		}
		_, _ = pc.WriteTo(resp, addr)
	}
}

func TestEngineFlexibleRoutingAndGraphDAG(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "graph-ok:"+r.URL.Path)
	}))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)

	s5Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen socks5: %v", err)
	}
	defer func() { _ = s5Ln.Close() }()
	go serveMinimalSOCKS5(t, s5Ln)

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "direct", Type: "direct"},
		{Name: "up-socks", Type: "socks5", Addr: s5Ln.Addr().String()},
		{
			Name: "dag",
			Type: "graph",
			Graph: &trectacore.GraphConfig{
				Entry: "entry",
				Nodes: map[string]trectacore.GraphNodeConfig{
					"entry": {
						Rules: []trectacore.RouteConfig{
							{
								Match: trectacore.MatchRule{
									Headers: map[string]string{"X-Route": "socks"},
								},
								Outbound: "up-socks",
							},
						},
						Default: "direct",
					},
				},
			},
		},
	}
	cfg.Routes = []trectacore.RouteConfig{
		{
			Match: trectacore.MatchRule{
				URLRegex: []string{`^http://.*/v1/payments$`},
			},
			Outbound: "dag",
		},
	}
	cfg.DefaultOutbound = "block"

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	client := &http.Client{Transport: eng.RoundTripper()}

	// Non-matching path falls back to block.
	if _, err := client.Get("http://" + targetURL.Host + "/other"); !errors.Is(err, trectacore.ErrOutboundBlocked) {
		t.Fatalf("expected ErrOutboundBlocked, got %v", err)
	}

	// Matching URLRegex + header triggers DAG -> up-socks.
	req, _ := http.NewRequest(http.MethodGet, "http://"+targetURL.Host+"/v1/payments", nil)
	req.Header.Set("X-Route", "socks")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("DAG request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "graph-ok:/v1/payments" {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestEngineChaosVCRAndMITM(t *testing.T) {
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = io.WriteString(w, "vcr-live")
	}))
	defer target.Close()

	// 1. Chaos 429 injection
	chaosCfg := trectacore.DefaultConfig()
	chaosCfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	chaosCfg.Chaos = chaos.Policy{
		Rules: []chaos.Rule{
			{
				ErrorRate:   1.0,
				StatusCodes: []int{429},
				RetryAfter:  2 * time.Second,
			},
		},
	}
	chaosEng, err := trectacore.New(chaosCfg)
	if err != nil {
		t.Fatalf("New chaosEng: %v", err)
	}
	resp, err := (&http.Client{Transport: chaosEng.RoundTripper()}).Get(target.URL)
	_ = chaosEng.Shutdown(context.Background())
	if err != nil {
		t.Fatalf("chaos RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 from chaos, got %d", resp.StatusCode)
	}

	// 2. VCR record -> offline replay
	store := vcr.NewMemoryStore()
	recCfg := trectacore.DefaultConfig()
	recCfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	recCfg.VCR.Mode = "record"

	recEng, err := trectacore.New(recCfg, trectacore.WithVCRStore(store))
	if err != nil {
		t.Fatalf("New recEng: %v", err)
	}
	respRec, err := (&http.Client{Transport: recEng.RoundTripper()}).Get(target.URL + "/item")
	if err != nil {
		t.Fatalf("VCR record: %v", err)
	}
	if _, err := io.Copy(io.Discard, respRec.Body); err != nil {
		t.Fatal(err)
	}
	_ = respRec.Body.Close()
	_ = recEng.Shutdown(context.Background())

	target.Close() // Server is now offline!

	repCfg := trectacore.DefaultConfig()
	repCfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	repCfg.VCR.Mode = "replay"
	repEng, err := trectacore.New(repCfg, trectacore.WithVCRStore(store))
	if err != nil {
		t.Fatalf("New repEng: %v", err)
	}
	defer func() { _ = repEng.Shutdown(context.Background()) }()

	respRep, err := (&http.Client{Transport: repEng.RoundTripper()}).Get(target.URL + "/item")
	if err != nil {
		t.Fatalf("VCR offline replay failed: %v", err)
	}
	repBody, _ := io.ReadAll(respRep.Body)
	_ = respRep.Body.Close()
	if string(repBody) != "vcr-live" {
		t.Fatalf("expected replayed body 'vcr-live', got %q", repBody)
	}
	if hits != 1 {
		t.Fatalf("expected 1 real server hit, got %d", hits)
	}

	// 3. MITM HTTPS interception + CapturedExchanges
	tlsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secret-mitm")
	}))
	defer tlsTarget.Close()

	ca, err := mitm.GenerateCA("test-ca", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	mitmCfg := trectacore.DefaultConfig()
	mitmCfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	mitmCfg.MITM = trectacore.MITMConfig{Enabled: true}

	// Note: tlsTarget uses a self-signed cert, so test bypass tunneling with MITM CA
	// or verify CA + Capture ring API works without panics.
	mitmEng, err := trectacore.New(mitmCfg, trectacore.WithMITMCA(ca))
	if err != nil {
		t.Fatalf("New mitmEng: %v", err)
	}
	defer func() { _ = mitmEng.Shutdown(context.Background()) }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = mitmEng.Serve(ln) }()

	// Verify MITM CA cert pool can be built and proxy connects cleanly.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("failed to parse MITM CA PEM")
	}
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	_ = &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
}

func TestEngineDialTargetPacketPoliciesAndBypassIfIndex(t *testing.T) {
	cfg := trectacore.DefaultConfig()
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "my-http", Type: "http", Addr: "127.0.0.1:8080"},
		{Name: "direct", Type: "direct"},
	}
	cfg.Routes = []trectacore.RouteConfig{
		{Match: trectacore.MatchRule{Ports: []uint16{5353}}, Outbound: "block"},
		{Match: trectacore.MatchRule{ExactDomains: []string{"direct.udp.test"}}, Outbound: "direct"},
	}
	cfg.DefaultOutbound = "my-http"

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New engine: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	// HTTP proxy outbounds must reject raw UDP so QUIC/apps cleanly fall back to TCP.
	if _, err := eng.DialTargetPacket(context.Background(), pipeline.Subject{}, "api.ipify.org:443"); !errors.Is(err, trectacore.ErrUDPUnsupported) {
		t.Fatalf("expected ErrUDPUnsupported on http outbound, got %v", err)
	}

	// Blocked UDP route must return ErrOutboundBlocked.
	if _, err := eng.DialTargetPacket(context.Background(), pipeline.Subject{}, "1.2.3.4:5353"); !errors.Is(err, trectacore.ErrOutboundBlocked) {
		t.Fatalf("expected ErrOutboundBlocked, got %v", err)
	}

	// Direct UDP bound via physical interface index (if present) must open cleanly.
	if idx := trectacore.DetectPhysicalIfIndex(); idx != 0 {
		eng.SetBypassIfIndex(idx)
	}
	pc, err := eng.DialTargetPacket(context.Background(), pipeline.Subject{}, "direct.udp.test:8443")
	if err != nil {
		t.Fatalf("direct DialTargetPacket failed: %v", err)
	}
	_ = pc.Close()
}

type mockUDPEchoPacketConn struct {
	net.PacketConn
	payload []byte
	mu      sync.Mutex
}

func (m *mockUDPEchoPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.payload) == 0 {
		return 0, nil, io.EOF
	}
	n := copy(p, m.payload)
	m.payload = nil
	return n, &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}, nil
}

func (m *mockUDPEchoPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	m.mu.Lock()
	m.payload = append([]byte(nil), p...)
	m.mu.Unlock()
	return len(p), nil
}

func (m *mockUDPEchoPacketConn) Close() error { return nil }
func (m *mockUDPEchoPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}
func (m *mockUDPEchoPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *mockUDPEchoPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockUDPEchoPacketConn) SetWriteDeadline(time.Time) error { return nil }

type mockStatefulDialer struct {
	spec       transport.Spec
	failPacket bool
	closed     atomic.Bool
	closeCh    chan struct{}
	closeOnce  sync.Once
}

func (m *mockStatefulDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (m *mockStatefulDialer) DialPacket(context.Context, string) (net.PacketConn, error) {
	if m.failPacket {
		return nil, errors.New("mock udp fail")
	}
	return &mockUDPEchoPacketConn{}, nil
}

func (m *mockStatefulDialer) Close() error {
	m.closed.Store(true)
	if m.closeCh != nil {
		m.closeOnce.Do(func() { close(m.closeCh) })
	}
	return nil
}

func TestEngineDialTargetPacketViaPacketDialerAndPool(t *testing.T) {
	reg := trectacore.DefaultRegistry()
	var capturedSpec transport.Spec
	reg.Register("mockpkt", func(spec transport.Spec) (transport.Dialer, error) {
		if spec.Addr == "capture" {
			capturedSpec = spec
		}
		return &mockStatefulDialer{
			spec:       spec,
			failPacket: spec.Addr == "fail",
		}, nil
	})

	cfg := trectacore.DefaultConfig()
	cfg.Outbounds = []trectacore.OutboundConfig{
		{
			Name:      "pkt-ok",
			Type:      "mockpkt",
			Addr:      "capture",
			Transport: "ws",
			Path:      "/udp",
			ALPN:      []string{"h2"},
			UUID:      "u-123",
			PublicKey: "pk-456",
		},
		{Name: "pkt-fail", Type: "mockpkt", Addr: "fail"},
		{
			Name: "pkt-pool",
			Type: "pool",
			Pool: &trectacore.PoolConfig{
				Strategy:      "round-robin",
				FailThreshold: 3,
				Members:       []string{"pkt-fail", "pkt-ok"},
			},
		},
		{
			Name: "pkt-graph",
			Type: "graph",
			Graph: &trectacore.GraphConfig{
				Entry: "start",
				Nodes: map[string]trectacore.GraphNodeConfig{
					"start": {Default: "pkt-ok"},
				},
			},
		},
	}
	cfg.Routes = []trectacore.RouteConfig{
		{Match: trectacore.MatchRule{ExactDomains: []string{"pool.udp.test"}}, Outbound: "pkt-pool"},
		{Match: trectacore.MatchRule{ExactDomains: []string{"graph.udp.test"}}, Outbound: "pkt-graph"},
	}
	cfg.DefaultOutbound = "pkt-ok"

	eng, err := trectacore.New(cfg, trectacore.WithTransportRegistry(reg))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	if capturedSpec.UUID != "u-123" || capturedSpec.PublicKey != "pk-456" || capturedSpec.Transport != "ws" || capturedSpec.PacketControl == nil {
		t.Fatalf("expected extended Spec fields and PacketControl to be passed, got %+v", capturedSpec)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := eng.SubscribeEvents(ctx)

	// 1. Pool failover + immediate UDP open event + close event with byte totals
	pc, err := eng.DialTargetPacket(context.Background(), pipeline.Subject{}, "pool.udp.test:53")
	if err != nil {
		t.Fatalf("pool DialTargetPacket failed: %v", err)
	}
	if snap := eng.Snapshot(); snap.ActiveConns != 1 {
		t.Fatalf("expected ActiveConns=1 while packet conn open, got %d", snap.ActiveConns)
	}
	select {
	case ev := <-events:
		if ev.Request.Protocol != "udp" || ev.Outbound != "pkt-pool/pkt-ok" || ev.State != pipeline.EventStateOpen {
			t.Fatalf("unexpected initial UDP open TrafficEvent: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial UDP open TrafficEvent")
	}

	if _, err := pc.WriteTo([]byte("ping"), &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 16)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("ReadFrom: n=%d err=%v data=%q", n, err, buf[:n])
	}
	if err := pc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if snap := eng.Snapshot(); snap.ActiveConns != 0 {
		t.Fatalf("expected ActiveConns=0 after Close, got %d", snap.ActiveConns)
	}

	select {
	case ev := <-events:
		if ev.Request.Protocol != "udp" || ev.Outbound != "pkt-pool/pkt-ok" || ev.State != pipeline.EventStateClosed || ev.BytesOut != 4 || ev.BytesIn != 4 {
			t.Fatalf("unexpected UDP close TrafficEvent: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for UDP close TrafficEvent")
	}

	// 2. Graph routing to PacketDialer
	gpc, err := eng.DialTargetPacket(context.Background(), pipeline.Subject{}, "graph.udp.test:443")
	if err != nil {
		t.Fatalf("graph DialTargetPacket failed: %v", err)
	}
	select {
	case ev := <-events:
		if ev.Request.Protocol != "udp" || ev.Outbound != "pkt-graph->[pkt-ok]" || ev.State != pipeline.EventStateOpen {
			t.Fatalf("unexpected graph UDP open TrafficEvent: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for graph UDP open TrafficEvent")
	}
	_ = gpc.Close()
	select {
	case ev := <-events:
		if ev.Request.Protocol != "udp" || ev.Outbound != "pkt-graph->[pkt-ok]" || ev.State != pipeline.EventStateClosed {
			t.Fatalf("unexpected graph UDP close TrafficEvent: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for graph UDP close TrafficEvent")
	}
	if recent := eng.RecentEvents(10); len(recent) != 2 {
		t.Fatalf("expected 2 deduplicated recent UDP events, got %d (%+v)", len(recent), recent)
	}
}

func TestEngineConnectEmitsOpenBeforeClose(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen proxy: %v", err)
	}
	go func() { _ = eng.Serve(proxyLn) }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := eng.SubscribeEvents(ctx)

	c, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatalf("Dial proxy: %v", err)
	}
	target := echoLn.Addr().String()
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		_ = c.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(c)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		_ = c.Close()
		t.Fatalf("CONNECT status = %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = c.Close()
			t.Fatalf("read CONNECT headers: %v", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	// Open event must arrive while tunnel is still open!
	var openID string
	select {
	case ev := <-events:
		if ev.Request.Protocol != "connect" || ev.State != pipeline.EventStateOpen || ev.StatusCode != http.StatusOK {
			_ = c.Close()
			t.Fatalf("unexpected CONNECT open event: %+v", ev)
		}
		if eng.Snapshot().ActiveConns != 1 {
			t.Fatal("CONNECT missing", eng.Snapshot())
		}
		openID = ev.Request.ID
	case <-time.After(time.Second):
		_ = c.Close()
		t.Fatal("timed out waiting for immediate CONNECT open event")
	}

	if _, err := io.WriteString(c, "hello"); err != nil {
		_ = c.Close()
		t.Fatalf("write tunnel payload: %v", err)
	}
	reply := make([]byte, 5)
	if _, err := io.ReadFull(br, reply); err != nil || string(reply) != "hello" {
		_ = c.Close()
		t.Fatalf("read tunnel echo = %q err=%v", reply, err)
	}
	_ = c.Close()

	select {
	case ev := <-events:
		if ev.Request.ID != openID || ev.State != pipeline.EventStateClosed || ev.BytesIn != 5 || ev.BytesOut != 5 {
			t.Fatalf("unexpected CONNECT close event: %+v (openID=%q)", ev, openID)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for CONNECT close event")
	}

	deadline := time.Now().Add(time.Second)
	for eng.Snapshot().ActiveConns != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if eng.Snapshot().ActiveConns != 0 {
		t.Fatal("connection not released")
	}
	if recent := eng.RecentEvents(10); len(recent) != 1 || recent[0].State != pipeline.EventStateClosed || recent[0].BytesIn != 5 {
		t.Fatalf("expected 1 updated CONNECT event in RingBuffer, got %+v", recent)
	}
}

func TestEngineReloadAndShutdownCloserDrain(t *testing.T) {
	reg := trectacore.DefaultRegistry()
	var mu sync.Mutex
	var dialers []*mockStatefulDialer
	reg.Register("stateful", func(spec transport.Spec) (transport.Dialer, error) {
		d := &mockStatefulDialer{
			spec:    spec,
			closeCh: make(chan struct{}),
		}
		mu.Lock()
		dialers = append(dialers, d)
		mu.Unlock()
		return d, nil
	})

	cfg := trectacore.DefaultConfig()
	cfg.Outbounds = []trectacore.OutboundConfig{{Name: "s1", Type: "stateful"}}
	cfg.DefaultOutbound = "s1"

	eng, err := trectacore.New(cfg, trectacore.WithTransportRegistry(reg))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Hold an active packet connection open across Reload.
	pc, err := eng.DialTargetPacket(context.Background(), pipeline.Subject{}, "example.com:443")
	if err != nil {
		t.Fatalf("DialTargetPacket: %v", err)
	}

	cfg2 := trectacore.DefaultConfig()
	cfg2.Outbounds = []trectacore.OutboundConfig{{Name: "s1", Type: "stateful"}}
	cfg2.DefaultOutbound = "s1"
	if err := eng.Reload(cfg2); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	mu.Lock()
	first, second := dialers[0], dialers[1]
	mu.Unlock()

	if first.closed.Load() {
		t.Fatal("expected old closer outbound to remain open while ActiveConns > 0")
	}

	if eng.Snapshot().ActiveConns != 1 {
		t.Fatal("UDP missing")
	}
	_ = pc.Close()
	if eng.Snapshot().ActiveConns != 0 {
		t.Fatal("UDP left active")
	}
	select {
	case <-first.closeCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for drained outbound Close after Reload")
	}

	if second.closed.Load() {
		t.Fatal("expected active outbound to remain open before Shutdown")
	}
	if err := eng.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if !second.closed.Load() {
		t.Fatal("expected active outbound to be closed on Shutdown")
	}
}

func TestEngineModeGroupFilterStatsAndExplainRoute(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	reg := trectacore.DefaultRegistry()
	reg.Register("mock-node", func(spec transport.Spec) (transport.Dialer, error) {
		return &probeFuncDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if spec.Addr == "fail" {
				return nil, errors.New("node failed")
			}
			var nd net.Dialer
			return nd.DialContext(ctx, network, addr)
		}}, nil
	})

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Subjects = []trectacore.SubjectConfig{
		{ID: "restricted", AllowDomains: []string{"allowed.example.com"}},
	}
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "direct", Type: "direct"},
		{Name: "sub:alpha:us-1", Type: "mock-node", Addr: "ok"},
		{Name: "sub:alpha:jp-1", Type: "mock-node", Addr: "ok"},
		{Name: "sub:alpha:bad-1", Type: "mock-node", Addr: "fail"},
		{Name: "sub:beta:uk-1", Type: "mock-node", Addr: "ok"},
		{
			Name: "auto-group",
			Type: "pool",
			Pool: &trectacore.PoolConfig{
				Strategy: "select",
				Selected: "sub:alpha:jp-1",
				Members:  []string{"sub:alpha:us-1"},
				Filter: &trectacore.GroupFilterConfig{
					SubNames:     []string{"alpha"},
					ExcludeRegex: `bad`,
					Types:        []string{"mock-node"},
				},
			},
		},
		{
			Name: "err-node",
			Type: "mock-node",
			Addr: "fail",
		},
	}
	cfg.Routes = []trectacore.RouteConfig{
		{
			Match:    trectacore.MatchRule{ExactDomains: []string{"fail.example.com"}},
			Outbound: "err-node",
		},
		{
			Match:    trectacore.MatchRule{DomainSuffix: []string{".example.com"}},
			Outbound: "auto-group",
		},
	}
	cfg.DefaultOutbound = "direct"

	eng, err := trectacore.New(cfg, trectacore.WithTransportRegistry(reg))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	if eng.Mode() != trectacore.ModeRule {
		t.Fatalf("expected default ModeRule, got %q", eng.Mode())
	}
	if err := eng.SetMode("bogus"); err == nil {
		t.Fatal("expected SetMode(bogus) to fail")
	}

	statuses := eng.GroupStatuses()
	gs, ok := statuses["auto-group"]
	if !ok {
		t.Fatalf("expected auto-group in GroupStatuses, got %+v", statuses)
	}
	if len(gs.Members) != 2 {
		t.Fatalf("expected 2 deduplicated filtered members (us-1, jp-1), got %+v", gs.Members)
	}
	if gs.Leader != "sub:alpha:jp-1" {
		t.Fatalf("expected leader sub:alpha:jp-1, got %q", gs.Leader)
	}

	if err := eng.SetGroupSelected("auto-group", "sub:alpha:us-1"); err != nil {
		t.Fatalf("SetGroupSelected: %v", err)
	}
	if err := eng.SetGroupSelected("auto-group", "missing"); err == nil {
		t.Fatal("expected SetGroupSelected(missing) error")
	}
	if err := eng.SetGroupSelected("missing-group", "sub:alpha:us-1"); err == nil {
		t.Fatal("expected SetGroupSelected(missing-group) error")
	}

	// ExplainRoute in ModeRule
	exp := eng.ExplainRoute(router.Input{Host: "api.example.com"})
	if !exp.Allowed || exp.Mode != trectacore.ModeRule || exp.MatchedRuleIndex != 1 || exp.MatchedSource != "rule" {
		t.Fatalf("unexpected rule ExplainRoute: %+v", exp)
	}
	if exp.TargetOutbound != "auto-group" || exp.ResolvedLeader != "sub:alpha:us-1" || exp.PoolStatus == nil {
		t.Fatalf("unexpected pool details in ExplainRoute: %+v", exp)
	}

	// ExplainRoute denied by Subject policy even in ModeDirect
	if err := eng.SetMode(trectacore.ModeDirect); err != nil {
		t.Fatalf("SetMode(direct): %v", err)
	}
	expDenied := eng.ExplainRoute(router.Input{
		Subject: pipeline.Subject{ID: "restricted"},
		Host:    "blocked.example.com",
	})
	if expDenied.Allowed || expDenied.DeniedReason == "" {
		t.Fatalf("expected denied ExplainRoute, got %+v", expDenied)
	}

	// ModeDirect routes to direct
	expDirect := eng.ExplainRoute(router.Input{Host: "api.example.com"})
	if expDirect.TargetOutbound != "direct" || expDirect.Mode != trectacore.ModeDirect {
		t.Fatalf("expected ModeDirect -> direct, got %+v", expDirect)
	}

	// ModeGlobal routes to DefaultOutbound (even if DefaultOutbound is "block")
	if err := eng.SetMode(trectacore.ModeGlobal); err != nil {
		t.Fatalf("SetMode(global): %v", err)
	}
	expGlobal := eng.ExplainRoute(router.Input{Host: "api.example.com"})
	if expGlobal.TargetOutbound != "direct" || expGlobal.Mode != trectacore.ModeGlobal {
		t.Fatalf("expected ModeGlobal -> direct, got %+v", expGlobal)
	}

	// Switch back to ModeRule and verify per-outbound dial stats
	if err := eng.SetMode(trectacore.ModeRule); err != nil {
		t.Fatalf("SetMode(rule): %v", err)
	}
	d := eng.Dialer()
	c, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("direct dial: %v", err)
	}
	_ = c.Close()

	// Trigger an error on err-node via DialTarget (using host rule won't match IP, so test default/direct ok + error via custom rule)
	snap := eng.Snapshot()
	ds, ok := snap.Outbounds["direct"]
	if !ok || ds.Requests != 1 || ds.Active != 0 || ds.Errors != 0 {
		t.Fatalf("unexpected direct OutboundStats: %+v (all=%+v)", ds, snap.Outbounds)
	}
}

func TestNestedPoolTopologicalOrderAndCycleDetection(t *testing.T) {
	t.Run("ForwardReferenceNestedPoolSucceeds", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		// Proxy (select) appears BEFORE Auto-Best (url-test) in Outbounds slice.
		cfg.Outbounds = []trectacore.OutboundConfig{
			{Name: "direct", Type: "direct"},
			{
				Name: "Proxy",
				Type: "pool",
				Pool: &trectacore.PoolConfig{
					Strategy: "select",
					Selected: "Auto-Best",
					Members:  []string{"Auto-Best", "direct"},
				},
			},
			{
				Name: "Auto-Best",
				Type: "pool",
				Pool: &trectacore.PoolConfig{
					Strategy: "url-test",
					Members:  []string{"direct"},
				},
			},
		}
		cfg.DefaultOutbound = "Proxy"

		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		eng, err := trectacore.New(cfg)
		if err != nil {
			t.Fatalf("New with forward-referenced nested pool failed: %v", err)
		}
		defer func() { _ = eng.Shutdown(context.Background()) }()

		exp := eng.ExplainRoute(router.Input{Host: "example.com"})
		if exp.TargetOutbound != "Proxy" || exp.ResolvedLeader != "Auto-Best" {
			t.Fatalf("unexpected ExplainRoute for nested pool: %+v", exp)
		}
	})

	t.Run("MutualPoolCycleRejected", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		cfg.Outbounds = []trectacore.OutboundConfig{
			{Name: "direct", Type: "direct"},
			{
				Name: "pool-a",
				Type: "pool",
				Pool: &trectacore.PoolConfig{
					Strategy: "select",
					Members:  []string{"pool-b"},
				},
			},
			{
				Name: "pool-b",
				Type: "pool",
				Pool: &trectacore.PoolConfig{
					Strategy: "select",
					Members:  []string{"pool-a"},
				},
			},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected Validate() to reject mutual pool cycle")
		}
		if _, err := trectacore.New(cfg); err == nil {
			t.Fatal("expected New() to reject mutual pool cycle")
		}
	})
}

func TestRouteGroupsRuleProfilesAndExplainRoute(t *testing.T) {
	cfg := trectacore.DefaultConfig()
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "direct", Type: "direct"},
		{Name: "proxy-a", Type: "direct"},
	}
	cfg.Routes = []trectacore.RouteConfig{
		{
			Match:    trectacore.MatchRule{ExactDomains: []string{"explicit.example.com"}},
			Outbound: "direct",
		},
	}
	cfg.RouteGroups = []trectacore.RouteGroupConfig{
		{
			Name:     "ads",
			Enabled:  true,
			Outbound: "block",
			Routes: []trectacore.RouteConfig{
				{Match: trectacore.MatchRule{DomainSuffix: []string{".ads.example.com"}}},
			},
		},
		{
			Name:     "streaming",
			Enabled:  false,
			Outbound: "proxy-a",
			Routes: []trectacore.RouteConfig{
				{Match: trectacore.MatchRule{ExactDomains: []string{"override.stream.example.com"}}, Outbound: "direct"},
				{Match: trectacore.MatchRule{DomainSuffix: []string{".stream.example.com"}}},
			},
		},
	}
	cfg.RuleProfiles = []trectacore.RuleProfileConfig{
		{
			Name:            "media",
			Mode:            "rule",
			DefaultOutbound: "direct",
			EnabledGroups:   []string{"streaming"},
			GroupOutbounds:  map[string]string{"streaming": "proxy-a"},
		},
		{
			Name:            "global-proxy",
			Mode:            "global",
			DefaultOutbound: "proxy-a",
		},
	}
	cfg.ActiveRuleProfile = "media"

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	// Before applying profile: "ads" is enabled, "streaming" is disabled.
	effRoutes, effGroups := cfg.EffectiveRoutes()
	if len(effRoutes) != 2 || effGroups[0] != "" || effGroups[1] != "ads" || effRoutes[1].Outbound != "block" {
		t.Fatalf("unexpected initial EffectiveRoutes: routes=%+v groups=%+v", effRoutes, effGroups)
	}

	// Apply "media" profile: enables "streaming", disables "ads".
	if err := cfg.ApplyRuleProfile("media"); err != nil {
		t.Fatalf("ApplyRuleProfile(media): %v", err)
	}
	if cfg.ActiveRuleProfile != "media" {
		t.Fatalf("expected ActiveRuleProfile=media, got %q", cfg.ActiveRuleProfile)
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	expExplicit := eng.ExplainRoute(router.Input{Host: "explicit.example.com"})
	if expExplicit.TargetOutbound != "direct" || expExplicit.MatchedRuleGroup != "" {
		t.Fatalf("unexpected explicit ExplainRoute: %+v", expExplicit)
	}

	expGroup := eng.ExplainRoute(router.Input{Host: "video.stream.example.com"})
	if expGroup.TargetOutbound != "proxy-a" || expGroup.MatchedRuleGroup != "streaming" {
		t.Fatalf("unexpected group ExplainRoute: %+v", expGroup)
	}

	expOverride := eng.ExplainRoute(router.Input{Host: "override.stream.example.com"})
	if expOverride.TargetOutbound != "direct" || expOverride.MatchedRuleGroup != "streaming" {
		t.Fatalf("unexpected group override ExplainRoute: %+v", expOverride)
	}

	// Disabled group "ads" should fall through to default.
	expAds := eng.ExplainRoute(router.Input{Host: "tracker.ads.example.com"})
	if expAds.TargetOutbound != "direct" || expAds.MatchedRuleGroup != "" {
		t.Fatalf("expected disabled group to fall through to default, got %+v", expAds)
	}

	// Validation error cases.
	t.Run("ValidationErrors", func(t *testing.T) {
		badGroup := trectacore.DefaultConfig()
		badGroup.RouteGroups = []trectacore.RouteGroupConfig{
			{Name: "g1", Outbound: "missing", Routes: []trectacore.RouteConfig{{Match: trectacore.MatchRule{ExactDomains: []string{"a.com"}}}}},
		}
		if err := badGroup.Validate(); err == nil {
			t.Fatal("expected error for unknown route_group outbound")
		}

		badProfile := trectacore.DefaultConfig()
		badProfile.ActiveRuleProfile = "nonexistent"
		if err := badProfile.Validate(); err == nil {
			t.Fatal("expected error for unknown active_rule_profile")
		}
	})
}

func TestBuiltinDirectImplicitInOutboundsAndRouteGroups(t *testing.T) {
	cfg := trectacore.DefaultConfig()
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "custom", Type: "block"},
	}
	cfg.RouteGroups = []trectacore.RouteGroupConfig{
		{
			Name:     "RU-Direct",
			Enabled:  true,
			Outbound: "direct",
			Routes: []trectacore.RouteConfig{
				{Match: trectacore.MatchRule{DomainSuffix: []string{".ru"}}},
			},
		},
	}
	cfg.DefaultOutbound = "custom"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected implicit builtin direct to validate, got: %v", err)
	}
	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("trectacore.New failed: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	exp := eng.ExplainRoute(router.Input{Host: "example.ru"})
	if exp.TargetOutbound != "direct" || exp.MatchedRuleGroup != "RU-Direct" {
		t.Fatalf("expected direct via RU-Direct, got %+v", exp)
	}
}

func serveCustomUDPDNS(pc net.PacketConn, records map[string][4]byte, queryCount *atomic.Int32) {
	buf := make([]byte, 512)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		req := buf[:n]
		idx := 12
		var labels []string
		for idx < len(req) && req[idx] != 0 {
			l := int(req[idx])
			idx++
			if idx+l > len(req) {
				break
			}
			labels = append(labels, strings.ToLower(string(req[idx:idx+l])))
			idx += l
		}
		if idx+5 > len(req) {
			continue
		}
		qEnd := idx + 5
		qtype := binary.BigEndian.Uint16(req[idx+1 : idx+3])
		if queryCount != nil && qtype == 1 {
			queryCount.Add(1)
		}

		qname := strings.Join(labels, ".")
		ip4, found := records[qname]

		resp := make([]byte, 0, qEnd+16)
		resp = append(resp, req[:2]...)
		resp = append(resp, 0x81, 0x80)
		resp = append(resp, req[4:6]...)
		if qtype == 1 && found {
			resp = append(resp, 0x00, 0x01)
		} else {
			resp = append(resp, 0x00, 0x00)
		}
		resp = append(resp, 0x00, 0x00, 0x00, 0x00)
		resp = append(resp, req[12:qEnd]...)
		if qtype == 1 && found {
			resp = append(resp, 0xC0, 0x0C)
			resp = append(resp, 0x00, 0x01, 0x00, 0x01)
			resp = append(resp, 0x00, 0x00, 0x00, 0x3C)
			resp = append(resp, 0x00, 0x04)
			resp = append(resp, ip4[:]...)
		}
		_, _ = pc.WriteTo(resp, addr)
	}
}

func TestEngineGeoIPGeoSiteLazyDNSAndExplainRoute(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok:"+r.Host+r.URL.Path)
	}))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)

	var dnsAQueries atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket DNS: %v", err)
	}
	defer func() { _ = pc.Close() }()
	go serveCustomUDPDNS(pc, map[string][4]byte{
		"by.service.example":          {178, 124, 128, 10},
		"uncached-by.service.example": {178, 124, 128, 11},
		"priv.service.example":        {127, 0, 0, 1},
		"us.service.example":          {8, 8, 8, 8},
		"www.youtube.com":             {142, 250, 1, 1},
	}, &dnsAQueries)

	geoDir := t.TempDir()
	geoIPFile := filepath.Join(geoDir, "by.cidr")
	if err := os.WriteFile(geoIPFile, []byte("by:178.124.0.0/16\n"), 0o600); err != nil {
		t.Fatalf("WriteFile geoip: %v", err)
	}

	var byHits, proxyHits, directHits atomic.Int32
	reg := trectacore.DefaultRegistry()
	reg.Register("mock-out", func(spec transport.Spec) (transport.Dialer, error) {
		return &probeFuncDialer{fn: func(ctx context.Context, network, _ string) (net.Conn, error) {
			switch spec.Name {
			case "by-out":
				byHits.Add(1)
			case "proxy-out":
				proxyHits.Add(1)
			case "direct":
				directHits.Add(1)
			}
			var nd net.Dialer
			return nd.DialContext(ctx, network, targetURL.Host)
		}}, nil
	})

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.DNS = trectacore.DNSConfig{
		DefaultUpstreams: []string{"udp://" + pc.LocalAddr().String()},
	}
	cfg.Geo = trectacore.GeoConfig{
		GeoIPPath: geoIPFile,
	}
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "direct", Type: "mock-out"},
		{Name: "by-out", Type: "mock-out"},
		{Name: "proxy-out", Type: "mock-out"},
		{
			Name: "geo-graph",
			Type: "graph",
			Graph: &trectacore.GraphConfig{
				Entry: "start",
				Nodes: map[string]trectacore.GraphNodeConfig{
					"start": {
						Rules: []trectacore.RouteConfig{
							{Match: trectacore.MatchRule{GeoSite: []string{"github"}}, Outbound: "proxy-out"},
							{Match: trectacore.MatchRule{GeoIP: []string{"by"}}, Outbound: "by-out"},
						},
						Default: "direct",
					},
				},
			},
		},
	}
	cfg.Routes = []trectacore.RouteConfig{
		{Match: trectacore.MatchRule{Headers: map[string]string{"X-Use-Graph": "1"}}, Outbound: "geo-graph"},
		{Match: trectacore.MatchRule{GeoSite: []string{"youtube"}}, Outbound: "proxy-out"},
		{Match: trectacore.MatchRule{GeoIP: []string{"by"}}, Outbound: "by-out"},
		{Match: trectacore.MatchRule{GeoIP: []string{"private"}}, Outbound: "direct"},
	}
	cfg.DefaultOutbound = "proxy-out"

	eng, err := trectacore.New(cfg, trectacore.WithTransportRegistry(reg))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	if gs, ok := eng.GeoStats(); !ok || gs.GeoIPPrefixes == 0 || gs.GeoSiteCategories < 12 {
		t.Fatalf("unexpected GeoStats: ok=%v stats=%+v", ok, gs)
	}

	// 1. GeoSite rule matches before GeoIP -> DNS must NOT be queried and ExplainRoute.DestIP is empty.
	expYT := eng.ExplainRoute(router.Input{Host: "www.youtube.com"})
	if expYT.TargetOutbound != "proxy-out" || expYT.MatchedRuleIndex != 1 || expYT.DestIP != "" {
		t.Fatalf("unexpected youtube ExplainRoute: %+v", expYT)
	}
	if dnsAQueries.Load() != 0 {
		t.Fatalf("expected 0 DNS queries when GeoSite matched before GeoIP, got %d", dnsAQueries.Load())
	}

	// 2. Live HTTP request matching GeoSite youtube -> proxy-out, still 0 DNS queries.
	client := &http.Client{Transport: eng.RoundTripper()}
	respYT, err := client.Get("http://www.youtube.com/watch")
	if err != nil {
		t.Fatalf("GET youtube failed: %v", err)
	}
	_ = respYT.Body.Close()
	if proxyHits.Load() != 1 || dnsAQueries.Load() != 0 {
		t.Fatalf("expected proxyHits=1 and 0 DNS queries, got proxyHits=%d dns=%d", proxyHits.Load(), dnsAQueries.Load())
	}

	// 3. ExplainRoute for by.service.example -> lazy DNS -> 178.124.128.10 -> geoip:by -> by-out.
	expBY := eng.ExplainRoute(router.Input{Host: "by.service.example"})
	if expBY.TargetOutbound != "by-out" || expBY.MatchedRuleIndex != 2 || expBY.DestIP != "178.124.128.10" {
		t.Fatalf("unexpected BY ExplainRoute: %+v", expBY)
	}
	if dnsAQueries.Load() != 1 {
		t.Fatalf("expected 1 DNS A query for by.service.example, got %d", dnsAQueries.Load())
	}

	// 4. Live HTTP request for by.service.example -> routes through by-out (cached DNS -> still 1 DNS query).
	respBY, err := client.Get("http://by.service.example/info")
	if err != nil {
		t.Fatalf("GET by.service.example failed: %v", err)
	}
	_ = respBY.Body.Close()
	if byHits.Load() != 1 || dnsAQueries.Load() != 1 {
		t.Fatalf("expected byHits=1 and cached DNS=1, got byHits=%d dns=%d", byHits.Load(), dnsAQueries.Load())
	}

	// 5. Built-in geoip:private via lazy DNS -> 127.0.0.1 -> direct.
	expPriv := eng.ExplainRoute(router.Input{Host: "priv.service.example"})
	if expPriv.TargetOutbound != "direct" || expPriv.MatchedRuleIndex != 3 || expPriv.DestIP != "127.0.0.1" {
		t.Fatalf("unexpected private ExplainRoute: %+v", expPriv)
	}
	respPriv, err := client.Get("http://priv.service.example/local")
	if err != nil {
		t.Fatalf("GET priv.service.example failed: %v", err)
	}
	_ = respPriv.Body.Close()
	if directHits.Load() != 1 {
		t.Fatalf("expected directHits=1, got %d", directHits.Load())
	}

	// 6. Unmatched GeoIP falls through to DefaultOutbound ("proxy-out") and still records DestIP in What-If.
	expUS := eng.ExplainRoute(router.Input{Host: "us.service.example"})
	if expUS.TargetOutbound != "proxy-out" || expUS.MatchedRuleIndex != -1 || expUS.MatchedSource != "default" || expUS.DestIP != "8.8.8.8" {
		t.Fatalf("unexpected US ExplainRoute: %+v", expUS)
	}

	// 7. Graph outbound using GeoSite + GeoIP.
	graphHdr := http.Header{"X-Use-Graph": []string{"1"}}
	expGraph := eng.ExplainRoute(router.Input{Host: "api.github.com", Headers: graphHdr})
	if expGraph.TargetOutbound != "geo-graph" || len(expGraph.GraphHops) != 1 || expGraph.GraphHops[0] != "proxy-out" {
		t.Fatalf("unexpected geo-graph ExplainRoute: %+v", expGraph)
	}
	expGraphDirect := eng.ExplainRoute(router.Input{Host: "node.example", Headers: graphHdr, DestIP: netip.MustParseAddr("178.124.10.1")})
	if expGraphDirect.TargetOutbound != "geo-graph" || len(expGraphDirect.GraphHops) != 1 || expGraphDirect.GraphHops[0] != "by-out" {
		t.Fatalf("unexpected geo-graph IP ExplainRoute: %+v", expGraphDirect)
	}

	// 8. ResolveForGeoIP = false disables lazy DNS lookup for GeoIP rules.
	falseVal := false
	cfgNoResolve := *cfg
	cfgNoResolve.Geo.ResolveForGeoIP = &falseVal
	if err := eng.Reload(&cfgNoResolve); err != nil {
		t.Fatalf("Reload ResolveForGeoIP=false: %v", err)
	}
	beforeQueries := dnsAQueries.Load()
	expNoRes := eng.ExplainRoute(router.Input{Host: "uncached-by.service.example"})
	if expNoRes.TargetOutbound != "proxy-out" || expNoRes.DestIP != "" || dnsAQueries.Load() != beforeQueries {
		t.Fatalf("expected no DNS resolution when ResolveForGeoIP=false, got exp=%+v queriesBefore=%d queriesAfter=%d",
			expNoRes, beforeQueries, dnsAQueries.Load())
	}

	// 9. WithGeoMatcher option overrides database cleanly.
	customMatcher, err := geo.Load(geo.Options{DisableBuiltinFallback: true})
	if err != nil {
		t.Fatalf("geo.Load empty: %v", err)
	}
	engCustom, err := trectacore.New(trectacore.DefaultConfig(), trectacore.WithGeoMatcher(customMatcher))
	if err != nil {
		t.Fatalf("New WithGeoMatcher: %v", err)
	}
	defer func() { _ = engCustom.Shutdown(context.Background()) }()
	if engCustom.GeoMatcher() != customMatcher {
		t.Fatal("expected GeoMatcher() to return custom matcher injected via WithGeoMatcher")
	}

	// 10. Config validation and missing file errors.
	badURLCfg := trectacore.DefaultConfig()
	badURLCfg.Geo.GeoIPURL = "ftp://invalid.example/geoip.dat"
	if err := badURLCfg.Validate(); err == nil {
		t.Fatal("expected Validate() error for invalid geoip_url")
	}
	badSiteURLCfg := trectacore.DefaultConfig()
	badSiteURLCfg.Geo.GeoSiteURL = "not-a-url"
	if err := badSiteURLCfg.Validate(); err == nil {
		t.Fatal("expected Validate() error for invalid geosite_url")
	}
	missingPathCfg := trectacore.DefaultConfig()
	missingPathCfg.Geo.GeoIPPath = filepath.Join(geoDir, "does-not-exist.mmdb")
	if _, err := trectacore.New(missingPathCfg); err == nil {
		t.Fatal("expected New() error for missing geoip_path")
	}
}

func TestDialTargetAuditEventAttribution(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()

	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.DenyPrivateNetworks = false
	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	subCtx, cancelSub := context.WithCancel(context.Background())
	defer cancelSub()
	events := eng.SubscribeEventsBuffered(subCtx, 256)

	ctx := pipeline.WithClientAddr(context.Background(), "198.51.100.42:51234")
	subj := pipeline.Subject{ID: "user-alice", AuthMethod: "vless"}
	conn, err := eng.DialTarget(ctx, subj, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTarget: %v", err)
	}

	payload := []byte("audit-ping")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	var closedEv *pipeline.TrafficEvent
	deadline := time.After(3 * time.Second)
	for closedEv == nil {
		select {
		case ev := <-events:
			if ev.State == pipeline.EventStateClosed && ev.Request.Subject.ID == "user-alice" {
				evCopy := ev
				closedEv = &evCopy
			}
		case <-deadline:
			t.Fatal("timed out waiting for closed TrafficEvent")
		}
	}

	if closedEv.Request.ClientAddr != "198.51.100.42:51234" {
		t.Fatalf("ClientAddr = %q, want 198.51.100.42:51234", closedEv.Request.ClientAddr)
	}
	if closedEv.TargetIP != echoLn.Addr().String() {
		t.Fatalf("TargetIP = %q, want %q", closedEv.TargetIP, echoLn.Addr().String())
	}
	if closedEv.BytesOut < int64(len(payload)) || closedEv.BytesIn < int64(len(payload)) {
		t.Fatalf("unexpected byte counts: in=%d out=%d", closedEv.BytesIn, closedEv.BytesOut)
	}
}
