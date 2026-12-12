package inbound

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/ssrf"
)

func startTestMixedFromSpec(t *testing.T, spec Spec) (*Mixed, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	m, err := NewMixedFromSpec(spec)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewMixedFromSpec: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- m.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = m.Shutdown(ctx)
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("Mixed.Serve returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Mixed.Serve did not exit on Shutdown")
		}
	})
	return m, ln.Addr().String()
}

func basicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func sendRawHTTPProxyRequest(t *testing.T, proxyAddr, rawReq string, method string) (*http.Response, []byte, net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", proxyAddr, err)
	}
	if _, err := io.WriteString(conn, rawReq); err != nil {
		_ = conn.Close()
		t.Fatalf("write request: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("ReadResponse: %v", err)
	}
	if method == http.MethodConnect && resp.StatusCode == http.StatusOK {
		return resp, nil, conn, br
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = conn.Close()
	return resp, body, nil, nil
}

func TestMixedHTTPAuthBasicAndBearer(t *testing.T) {
	echoAddr := startEchoTCPServer(t)

	var backendCalls atomic.Int32
	var lastSubj atomic.Value

	b := &mockBackend{
		onHTTP: func(w http.ResponseWriter, r *http.Request) {
			backendCalls.Add(1)
			subj, ok := SubjectFromContext(r.Context())
			if !ok {
				http.Error(w, "missing subject in context", http.StatusInternalServerError)
				return
			}
			lastSubj.Store(subj)

			if r.Method == http.MethodConnect {
				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "hijack unsupported", http.StatusInternalServerError)
					return
				}
				target, err := net.Dial("tcp", echoAddr)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				cc, bufRW, err := hj.Hijack()
				if err != nil {
					_ = target.Close()
					return
				}
				_, _ = cc.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				if bufRW.Reader.Buffered() > 0 {
					buf := make([]byte, bufRW.Reader.Buffered())
					_, _ = bufRW.Read(buf)
					_, _ = target.Write(buf)
				}
				go func() {
					_ = relayConn(context.Background(), cc, target)
				}()
				return
			}

			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok:"+subj.ID)
		},
	}

	_, addr := startTestMixedFromSpec(t, Spec{
		Type: "mixed",
		Backend: b,
		Auth: &AuthSpec{
			Required: true,
			Mode:     "any",
			Users: []UserSpec{
				{ID: "alice", Username: "alice", Password: "secret"},
				{ID: "svc-token", Token: "tok-secret"},
			},
		},
	})

	t.Run("GET_MissingAuth_407", func(t *testing.T) {
		before := backendCalls.Load()
		resp, _, _, _ := sendRawHTTPProxyRequest(t, addr,
			"GET http://example.com/get HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
			http.MethodGet,
		)
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d, want 407", resp.StatusCode)
		}
		if resp.Header.Get("Proxy-Authenticate") == "" {
			t.Fatal("expected Proxy-Authenticate header on 407")
		}
		if backendCalls.Load() != before {
			t.Fatal("backend should not be called on 407")
		}
	})

	t.Run("GET_BasicInvalid_407", func(t *testing.T) {
		before := backendCalls.Load()
		resp, _, _, _ := sendRawHTTPProxyRequest(t, addr,
			"GET http://example.com/get HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: "+basicAuthHeader("alice", "wrong")+"\r\nConnection: close\r\n\r\n",
			http.MethodGet,
		)
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d, want 407", resp.StatusCode)
		}
		if backendCalls.Load() != before {
			t.Fatal("backend should not be called on invalid Basic auth")
		}
	})

	t.Run("GET_BasicValid_SubjectVerified", func(t *testing.T) {
		resp, body, _, _ := sendRawHTTPProxyRequest(t, addr,
			"GET http://example.com/get HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: "+basicAuthHeader("alice", "secret")+"\r\nConnection: close\r\n\r\n",
			http.MethodGet,
		)
		if resp.StatusCode != http.StatusOK || string(body) != "ok:alice" {
			t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, body)
		}
		subj, _ := lastSubj.Load().(pipeline.Subject)
		if subj.ID != "alice" {
			t.Fatalf("subj.ID = %q, want %q", subj.ID, "alice")
		}
	})

	t.Run("GET_BearerInvalid_407", func(t *testing.T) {
		before := backendCalls.Load()
		resp, _, _, _ := sendRawHTTPProxyRequest(t, addr,
			"GET http://example.com/get HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Bearer bad-token\r\nConnection: close\r\n\r\n",
			http.MethodGet,
		)
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("status = %d, want 407", resp.StatusCode)
		}
		if backendCalls.Load() != before {
			t.Fatal("backend should not be called on invalid Bearer auth")
		}
	})

	t.Run("GET_BearerValid_SubjectVerified", func(t *testing.T) {
		resp, body, _, _ := sendRawHTTPProxyRequest(t, addr,
			"GET http://example.com/get HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Bearer tok-secret\r\nConnection: close\r\n\r\n",
			http.MethodGet,
		)
		if resp.StatusCode != http.StatusOK || string(body) != "ok:svc-token" {
			t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, body)
		}
		subj, _ := lastSubj.Load().(pipeline.Subject)
		if subj.ID != "svc-token" {
			t.Fatalf("subj.ID = %q, want %q", subj.ID, "svc-token")
		}
	})

	t.Run("CONNECT_MissingAndInvalid_407", func(t *testing.T) {
		before := backendCalls.Load()
		for _, hdr := range []string{"", "Proxy-Authorization: " + basicAuthHeader("alice", "bad") + "\r\n", "Proxy-Authorization: Bearer nope\r\n"} {
			req := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n" + hdr + "\r\n"
			resp, _, _, _ := sendRawHTTPProxyRequest(t, addr, req, http.MethodConnect)
			if resp.StatusCode != http.StatusProxyAuthRequired {
				t.Fatalf("CONNECT (%q) status = %d, want 407", strings.TrimSpace(hdr), resp.StatusCode)
			}
		}
		if backendCalls.Load() != before {
			t.Fatal("backend should not be called on rejected CONNECT")
		}
	})

	t.Run("CONNECT_BasicValid_SubjectAndTunnel", func(t *testing.T) {
		resp, _, conn, br := sendRawHTTPProxyRequest(t, addr,
			"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: "+basicAuthHeader("alice", "secret")+"\r\n\r\n",
			http.MethodConnect,
		)
		defer conn.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}
		subj, _ := lastSubj.Load().(pipeline.Subject)
		if subj.ID != "alice" {
			t.Fatalf("CONNECT Basic subj.ID = %q, want %q", subj.ID, "alice")
		}
		msg := []byte("connect-basic-ok")
		_, _ = conn.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(br, got); err != nil {
			t.Fatalf("read tunnel: %v", err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("tunnel = %q, want %q", got, msg)
		}
	})

	t.Run("CONNECT_BearerValid_SubjectAndTunnel", func(t *testing.T) {
		resp, _, conn, br := sendRawHTTPProxyRequest(t, addr,
			"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Bearer tok-secret\r\n\r\n",
			http.MethodConnect,
		)
		defer conn.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}
		subj, _ := lastSubj.Load().(pipeline.Subject)
		if subj.ID != "svc-token" {
			t.Fatalf("CONNECT Bearer subj.ID = %q, want %q", subj.ID, "svc-token")
		}
		msg := []byte("connect-bearer-ok")
		_, _ = conn.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(br, got); err != nil {
			t.Fatalf("read tunnel: %v", err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("tunnel = %q, want %q", got, msg)
		}
	})
}

func TestMixedSOCKS5RFC1929Auth(t *testing.T) {
	echoAddr := startEchoTCPServer(t)

	b := &mockBackend{
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			return net.Dial(network, echoAddr)
		},
	}

	_, addr := startTestMixedFromSpec(t, Spec{
		Type:    "mixed",
		Backend: b,
		Auth: &AuthSpec{
			Required: true,
			Mode:     "userpass",
			Users: []UserSpec{
				{ID: "alice", Username: "alice", Password: "secret"},
			},
		},
	})

	t.Run("NoAuthRejectedWhenRequireAuth", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var sel [2]byte
		if _, err := io.ReadFull(conn, sel[:]); err != nil {
			t.Fatalf("read method selection: %v", err)
		}
		if sel != [2]byte{0x05, 0xFF} {
			t.Fatalf("method selection = %x, want 05ff", sel)
		}
	})

	t.Run("WrongPasswordReturns0x01", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var sel [2]byte
		if _, err := io.ReadFull(conn, sel[:]); err != nil {
			t.Fatalf("read method selection: %v", err)
		}
		if sel != [2]byte{0x05, 0x02} {
			t.Fatalf("method selection = %x, want 0502", sel)
		}

		user, pass := "alice", "wrongpass"
		var authReq bytes.Buffer
		authReq.WriteByte(0x01)
		authReq.WriteByte(byte(len(user)))
		authReq.WriteString(user)
		authReq.WriteByte(byte(len(pass)))
		authReq.WriteString(pass)
		if _, err := conn.Write(authReq.Bytes()); err != nil {
			t.Fatalf("write auth: %v", err)
		}

		var authRep [2]byte
		if _, err := io.ReadFull(conn, authRep[:]); err != nil {
			t.Fatalf("read auth reply: %v", err)
		}
		if authRep != [2]byte{0x01, 0x01} {
			t.Fatalf("auth reply = %x, want 0101", authRep)
		}

		b.mu.Lock()
		dialCount := len(b.dials)
		b.mu.Unlock()
		if dialCount != 0 {
			t.Fatalf("expected 0 dials on failed auth, got %d", dialCount)
		}
	})

	t.Run("ValidUserPassPropagatesSubjectID", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			t.Fatalf("write greeting: %v", err)
		}
		var sel [2]byte
		if _, err := io.ReadFull(conn, sel[:]); err != nil {
			t.Fatalf("read method selection: %v", err)
		}
		if sel != [2]byte{0x05, 0x02} {
			t.Fatalf("method selection = %x, want 0502", sel)
		}

		user, pass := "alice", "secret"
		var authReq bytes.Buffer
		authReq.WriteByte(0x01)
		authReq.WriteByte(byte(len(user)))
		authReq.WriteString(user)
		authReq.WriteByte(byte(len(pass)))
		authReq.WriteString(pass)
		if _, err := conn.Write(authReq.Bytes()); err != nil {
			t.Fatalf("write auth: %v", err)
		}

		var authRep [2]byte
		if _, err := io.ReadFull(conn, authRep[:]); err != nil {
			t.Fatalf("read auth reply: %v", err)
		}
		if authRep != [2]byte{0x01, 0x00} {
			t.Fatalf("auth reply = %x, want 0100", authRep)
		}

		domain := "example.org"
		req := make([]byte, 0, 7+len(domain))
		req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(domain)))
		req = append(req, domain...)
		req = append(req, 0x01, 0xBB) // port 443
		if _, err := conn.Write(req); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}

		var rep [10]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatalf("read CONNECT reply: %v", err)
		}
		if rep[0] != 0x05 || rep[1] != 0x00 {
			t.Fatalf("CONNECT failed: %x", rep)
		}

		msg := []byte("socks5-rfc1929-ok")
		_, _ = conn.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read echo: %v", err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("echo = %q, want %q", got, msg)
		}

		b.mu.Lock()
		defer b.mu.Unlock()
		if len(b.dials) != 1 {
			t.Fatalf("expected 1 dial, got %d", len(b.dials))
		}
		if b.dials[0].subj.ID != "alice" {
			t.Fatalf("subj.ID = %q, want %q", b.dials[0].subj.ID, "alice")
		}
	})
}

func TestMixedBackwardsCompatibleUnauthenticated(t *testing.T) {
	echoAddr := startEchoTCPServer(t)

	b := &mockBackend{
		onHTTP: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "unauth-http-ok")
		},
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			return net.Dial(network, echoAddr)
		},
	}

	_, addr := startTestMixedFromSpec(t, Spec{
		Type:    "mixed",
		Backend: b,
	})

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}
	resp, err := client.Get("http://example.com/open")
	if err != nil {
		t.Fatalf("unauthenticated HTTP GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "unauth-http-ok" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, body)
	}

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		t.Fatalf("read selection: %v", err)
	}
	if sel != [2]byte{0x05, 0x00} {
		t.Fatalf("selection = %x, want 0500", sel)
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x00, 0x50}); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("CONNECT failed: %x", rep)
	}
}

func TestHardenSSRFPolicyAndGuardCheckAddrPort(t *testing.T) {
	// Even if a caller attempted to disable private network blocking and allow 127.0.0.1/32,
	// HardenSSRFPolicy must enforce DenyCIDRs + DenyPrivateNetworks + ControlAPIAddr port blocking.
	permissive := ssrf.Policy{
		DenyPrivateNetworks: false,
		AllowCIDRs:          []string{"127.0.0.1/32"},
	}

	hardened := HardenSSRFPolicy(permissive, HardeningOptions{
		ControlAPIAddr: "127.0.0.1:9091",
	})

	guard, err := ssrf.NewGuard(hardened)
	if err != nil {
		t.Fatalf("ssrf.NewGuard: %v", err)
	}

	if !guard.HasDeniedPort(9091) {
		t.Fatal("expected ControlAPIAddr port 9091 to be in guard denied ports")
	}
	if guard.HasDeniedPort(443) {
		t.Fatal("did not expect port 443 to be denied")
	}

	blockedTargets := []string{
		"127.0.0.1:80",
		"127.0.0.1:9091",
		"[::1]:80",
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:443",
		"169.254.169.254:80",
		"1.1.1.1:9091",
	}
	for _, raw := range blockedTargets {
		ap := netip.MustParseAddrPort(raw)
		if err := guard.CheckAddrPort(ap); !errors.Is(err, ssrf.ErrBlocked) {
			t.Errorf("CheckAddrPort(%s) = %v, want ssrf.ErrBlocked", raw, err)
		}
	}

	allowedTargets := []string{
		"1.1.1.1:443",
		"8.8.8.8:80",
		"[2606:4700:4700::1111]:443",
	}
	for _, raw := range allowedTargets {
		ap := netip.MustParseAddrPort(raw)
		if err := guard.CheckAddrPort(ap); err != nil {
			t.Errorf("CheckAddrPort(%s) unexpected error: %v", raw, err)
		}
	}

	// Verify IsPublicListenerType classification.
	for _, pub := range []string{"https-proxy", "https", "vless-reality", "reality", "trojan", "ss2022"} {
		if !IsPublicListenerType(pub) {
			t.Errorf("IsPublicListenerType(%q) = false, want true", pub)
		}
	}
	for _, priv := range []string{"", "mixed", "http", "reverse-egress"} {
		if IsPublicListenerType(priv) {
			t.Errorf("IsPublicListenerType(%q) = true, want false", priv)
		}
	}
}

func TestHardenSSRFPolicySMTPAndAmplifiersAndIMDSv6(t *testing.T) {
	defaultHardened := HardenSSRFPolicy(ssrf.Policy{}, HardeningOptions{})
	guard, err := ssrf.NewGuard(defaultHardened)
	if err != nil {
		t.Fatalf("ssrf.NewGuard: %v", err)
	}

	for _, port := range []uint16{25, 465, 587, 19, 11211} {
		if !guard.HasDeniedPort(port) {
			t.Errorf("expected port %d to be denied by default", port)
		}
	}

	for _, imds := range []string{"169.254.169.254:80", "[fd00:ec2::254]:80", "[fd20:ce::254]:80"} {
		ap := netip.MustParseAddrPort(imds)
		if err := guard.CheckAddrPort(ap); !errors.Is(err, ssrf.ErrBlocked) {
			t.Errorf("CheckAddrPort(%s) = %v, want ssrf.ErrBlocked", imds, err)
		}
	}

	smtpAllowed := HardenSSRFPolicy(ssrf.Policy{}, HardeningOptions{AllowSMTP: true})
	smtpGuard, err := ssrf.NewGuard(smtpAllowed)
	if err != nil {
		t.Fatalf("ssrf.NewGuard(AllowSMTP): %v", err)
	}
	for _, port := range []uint16{25, 465, 587} {
		if smtpGuard.HasDeniedPort(port) {
			t.Errorf("expected port %d to be allowed when AllowSMTP=true", port)
		}
	}
	for _, port := range []uint16{19, 11211} {
		if !smtpGuard.HasDeniedPort(port) {
			t.Errorf("expected amplifier port %d to remain denied when AllowSMTP=true", port)
		}
	}
}
