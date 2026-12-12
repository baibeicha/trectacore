package xtransports_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/presets"
	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/trojan"
	"github.com/baibeicha/trectacore/xtransports"
	"github.com/baibeicha/trectacore/xtransports/reality"
	"github.com/baibeicha/trectacore/xtransports/ss2022"
)

func startE2ETCPEchoServer(t *testing.T) (string, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen tcp: %v", err)
	}
	var conns atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), &conns, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func reserveDualPort(t *testing.T) string {
	t.Helper()
	for i := 0; i < 64; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		addr := pc.LocalAddr().String()
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			_ = pc.Close()
			continue
		}
		_ = ln.Close()
		_ = pc.Close()
		return addr
	}
	t.Fatal("failed to reserve dual TCP+UDP port on 127.0.0.1")
	return ""
}

func startEngineAndWait(t *testing.T, eng *trectacore.Engine, wantListeners int) ([]string, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- eng.ListenAndServe(ctx)
	}()

	deadline := time.Now().Add(5 * time.Second)
	var addrs []string
	for time.Now().Before(deadline) {
		addrs = eng.ListenerAddrs()
		if len(addrs) >= wantListeners {
			break
		}
		select {
		case err := <-errCh:
			cancel()
			t.Fatalf("ListenAndServe exited early: %v", err)
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
	if len(addrs) < wantListeners {
		cancel()
		_ = eng.Shutdown(context.Background())
		t.Fatalf("timed out waiting for %d listeners, got %d", wantListeners, len(addrs))
	}

	return addrs, func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		if err := eng.Shutdown(shutCtx); err != nil {
			t.Errorf("Engine.Shutdown: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Errorf("Engine.ListenAndServe: %v", err)
		}
	}
}

// newRedirectingTransportRegistry returns a transport.Registry whose "direct"
// dialer redirects virtualTarget (e.g. "93.184.216.34:80") to localEchoAddr so
// full E2E round-trips can traverse Engine's real hardened ssrf.Guard, router,
// and outbound pipeline without touching the internet.
func newRedirectingTransportRegistry(virtualTarget, localEchoAddr string) *transport.Registry {
	reg := presets.DefaultRegistry()
	reg.Register("direct", func(spec transport.Spec) (transport.Dialer, error) {
		dd, err := transport.NewDirectDialer(transport.Spec{
			LocalAddr: spec.LocalAddr,
			Timeout:   spec.Timeout,
			Resolver:  spec.Resolver,
		})
		if err != nil {
			return nil, err
		}
		return &redirectDialer{
			Dialer:        dd,
			virtualTarget: virtualTarget,
			localEchoAddr: localEchoAddr,
		}, nil
	})
	return reg
}

type redirectDialer struct {
	transport.Dialer
	virtualTarget string
	localEchoAddr string
}

func (r *redirectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr == r.virtualTarget {
		addr = r.localEchoAddr
	}
	return r.Dialer.DialContext(ctx, network, addr)
}

func generateSelfSignedCertPEM(t *testing.T, dnsName string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalECPrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func assertClientTargetBlocked(t *testing.T, dialFn func(context.Context, string) (net.Conn, error), target string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := dialFn(ctx, target)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ssrf-probe")); err != nil {
		return
	}
	buf := make([]byte, 32)
	if _, err := conn.Read(buf); err == nil {
		t.Fatalf("expected SSRF-blocked target %s to fail read, but read succeeded", target)
	}
}

func TestE2ERealityThroughEngine(t *testing.T) {
	const testUUID = "11223344-5566-7788-99aa-bbccddeeff00"
	const testShortID = "01020304"
	const testSNI = "www.example.com"

	t.Run("SSRFGuardAndProbingFallback", func(t *testing.T) {
		const destBody = "welcome-from-real-dest-site\n"
		destSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Dest-Site", "authentic")
			_, _ = io.WriteString(w, destBody)
		}))
		defer destSrv.Close()
		destAddr := strings.TrimPrefix(destSrv.URL, "https://")
		destCert := destSrv.Certificate()

		echoAddr, echoConns, stopEcho := startE2ETCPEchoServer(t)
		defer stopEcho()

		privB64, pubB64, err := reality.GenerateX25519Keypair()
		if err != nil {
			t.Fatalf("GenerateX25519Keypair: %v", err)
		}

		inReg := presets.DefaultInboundRegistry()
		xtransports.RegisterInboundAll(inReg)

		cfg := trectacore.DefaultConfig()
		cfg.ControlAPIAddr = "127.0.0.1:9091"
		cfg.DefaultOutbound = "direct"
		// Deliberately permissive SSRF settings; vless-reality must trigger HardenPublicServerConfig.
		cfg.SSRF.DenyPrivateNetworks = false
		cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
		cfg.Listeners = []trectacore.ListenerConfig{
			{
				Name:   "reality-in",
				Type:   "vless-reality",
				Listen: "127.0.0.1:0",
				Reality: &trectacore.RealityConfig{
					PrivateKey:  privB64,
					ShortIDs:    []string{testShortID},
					Dest:        destAddr,
					ServerNames: []string{testSNI},
					MaxTimeDiff: 2 * time.Minute,
				},
				Users: []trectacore.ListenerUserConfig{
					{ID: "alice", UUID: testUUID},
				},
			},
		}

		eng, err := trectacore.New(cfg, trectacore.WithInboundRegistry(inReg))
		if err != nil {
			t.Fatalf("trectacore.New: %v", err)
		}
		addrs, stopEng := startEngineAndWait(t, eng, 1)
		defer stopEng()
		srvAddr := addrs[0]

		// 1. Verify Engine's hardened ssrf.Guard blocks loopback, metadata, and ControlAPIAddr port 9091.
		d := eng.Dialer()
		for _, target := range []string{echoAddr, "169.254.169.254:80", "127.0.0.1:9091", "1.1.1.1:9091"} {
			c, err := d.DialContext(context.Background(), "tcp", target)
			if !errors.Is(err, ssrf.ErrBlocked) {
				if c != nil {
					_ = c.Close()
				}
				t.Errorf("DialContext(%s) = %v, want ssrf.ErrBlocked", target, err)
			}
		}

		// 2. Verify VLESS+REALITY client through Engine is also blocked from dialing 127.0.0.1, metadata, and 9091.
		client, err := reality.NewFromConfig(reality.Config{
			Addr:        srvAddr,
			UUID:        testUUID,
			ServerName:  testSNI,
			PublicKey:   pubB64,
			ShortID:     testShortID,
			Fingerprint: "chrome",
		})
		if err != nil {
			t.Fatalf("reality.NewFromConfig: %v", err)
		}
		for _, blockedTarget := range []string{echoAddr, "169.254.169.254:80", "127.0.0.1:9091"} {
			assertClientTargetBlocked(t, func(ctx context.Context, addr string) (net.Conn, error) {
				return client.DialContext(ctx, "tcp", addr)
			}, blockedTarget)
		}
		if echoConns.Load() != 0 {
			t.Fatalf("expected 0 echo connections when SSRF-blocked, got %d", echoConns.Load())
		}

		// 3. Active probing fallback: raw HTTPS client -> transparent splice to mock Dest site.
		certPool := x509.NewCertPool()
		certPool.AddCert(destCert)
		httpClient := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    certPool,
					ServerName: "127.0.0.1",
				},
			},
		}
		resp, err := httpClient.Get("https://" + srvAddr + "/probe")
		if err != nil {
			t.Fatalf("spliced HTTPS GET failed: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read spliced body: %v", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != destBody || resp.Header.Get("X-Dest-Site") != "authentic" {
			t.Fatalf("unexpected spliced HTTPS response: status=%d header=%q body=%q", resp.StatusCode, resp.Header.Get("X-Dest-Site"), string(body))
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, destCert.Raw) {
			t.Fatal("expected spliced HTTPS connection to present Dest's exact TLS certificate")
		}

		// 4. Invalid ShortID -> spliced to Dest (handshake fails on client).
		badShortClient, err := reality.NewFromConfig(reality.Config{
			Addr:        srvAddr,
			UUID:        testUUID,
			ServerName:  testSNI,
			PublicKey:   pubB64,
			ShortID:     "deadbeef",
			Fingerprint: "chrome",
		})
		if err != nil {
			t.Fatalf("badShortClient: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := badShortClient.DialContext(ctx, "tcp", "1.1.1.1:80"); err == nil {
			t.Fatal("expected invalid ShortID handshake to fail")
		}
	})

	t.Run("FullRoundTripThroughEngine", func(t *testing.T) {
		destSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "dest")
		}))
		defer destSrv.Close()
		destAddr := strings.TrimPrefix(destSrv.URL, "https://")

		echoAddr, _, stopEcho := startE2ETCPEchoServer(t)
		defer stopEcho()

		privB64, pubB64, err := reality.GenerateX25519Keypair()
		if err != nil {
			t.Fatalf("GenerateX25519Keypair: %v", err)
		}

		const virtualEchoTarget = "93.184.216.34:80"
		inReg := presets.DefaultInboundRegistry()
		xtransports.RegisterInboundAll(inReg)
		tReg := newRedirectingTransportRegistry(virtualEchoTarget, echoAddr)

		cfg := trectacore.DefaultConfig()
		cfg.ControlAPIAddr = "127.0.0.1:9091"
		cfg.DefaultOutbound = "direct"
		cfg.Listeners = []trectacore.ListenerConfig{
			{
				Name:   "reality-in",
				Type:   "vless-reality",
				Listen: "127.0.0.1:0",
				Reality: &trectacore.RealityConfig{
					PrivateKey:  privB64,
					ShortIDs:    []string{testShortID},
					Dest:        destAddr,
					ServerNames: []string{testSNI},
				},
				Users: []trectacore.ListenerUserConfig{
					{ID: "alice", UUID: testUUID},
				},
			},
		}

		eng, err := trectacore.New(cfg,
			trectacore.WithInboundRegistry(inReg),
			trectacore.WithTransportRegistry(tReg),
		)
		if err != nil {
			t.Fatalf("trectacore.New: %v", err)
		}
		addrs, stopEng := startEngineAndWait(t, eng, 1)
		defer stopEng()
		srvAddr := addrs[0]

		client, err := reality.NewFromConfig(reality.Config{
			Addr:        srvAddr,
			UUID:        testUUID,
			ServerName:  testSNI,
			PublicKey:   pubB64,
			ShortID:     testShortID,
			Fingerprint: "chrome",
		})
		if err != nil {
			t.Fatalf("reality.NewFromConfig: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := client.DialContext(ctx, "tcp", virtualEchoTarget)
		if err != nil {
			t.Fatalf("client.DialContext: %v", err)
		}
		payload := []byte("hello-reality-through-engine")
		if _, err := conn.Write(payload); err != nil {
			_ = conn.Close()
			t.Fatalf("conn.Write: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			_ = conn.Close()
			t.Fatalf("io.ReadFull: %v", err)
		}
		_ = conn.Close()
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo mismatch: got %q, want %q", got, payload)
		}

		// ControlAPIAddr port 9091 is still blocked by Engine.dial DenyPorts guard.
		assertClientTargetBlocked(t, func(ctx context.Context, addr string) (net.Conn, error) {
			return client.DialContext(ctx, "tcp", addr)
		}, "127.0.0.1:9091")
	})
}

func TestE2ETrojanAndSS2022ThroughEngine(t *testing.T) {
	t.Run("TrojanFullRoundTripFallbackAndSSRF", func(t *testing.T) {
		const trojanPassword = "e2e-trojan-secret-password"
		const mockFallbackBody = "<html><body>Trojan Camouflage Site</body></html>"

		certPEM, keyPEM := generateSelfSignedCertPEM(t, "trojan.test")
		var fallbackHits atomic.Int32
		mockSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fallbackHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, mockFallbackBody)
		}))
		defer mockSite.Close()
		fbAddr := strings.TrimPrefix(mockSite.URL, "http://")

		echoAddr, echoConns, stopEcho := startE2ETCPEchoServer(t)
		defer stopEcho()

		inReg := presets.DefaultInboundRegistry()
		xtransports.RegisterInboundAll(inReg)

		newTrojanCfg := func() *trectacore.Config {
			cfg := trectacore.DefaultConfig()
			cfg.ControlAPIAddr = "127.0.0.1:9091"
			cfg.DefaultOutbound = "direct"
			cfg.Listeners = []trectacore.ListenerConfig{
				{
					Name:     "trojan-in",
					Type:     "trojan",
					Listen:   "127.0.0.1:0",
					Password: trojanPassword,
					TLS: &trectacore.ListenerTLSConfig{
						Enabled: true,
						CertPEM: certPEM,
						KeyPEM:  keyPEM,
					},
					Fallback: &trectacore.FallbackConfig{
						Addr: fbAddr,
					},
				},
			}
			return cfg
		}

		// Part A: Full round-trip + fallback + ControlAPI port block.
		const virtualEchoTarget = "93.184.216.34:80"
		eng, err := trectacore.New(newTrojanCfg(),
			trectacore.WithInboundRegistry(inReg),
			trectacore.WithTransportRegistry(newRedirectingTransportRegistry(virtualEchoTarget, echoAddr)),
		)
		if err != nil {
			t.Fatalf("trectacore.New (trojan round-trip): %v", err)
		}
		addrs, stopEng := startEngineAndWait(t, eng, 1)
		srvAddr := addrs[0]

		client, err := trojan.New(trojan.Config{
			Addr:               srvAddr,
			Password:           trojanPassword,
			TLS:                true,
			ServerName:         "trojan.test",
			InsecureSkipVerify: true,
		})
		if err != nil {
			stopEng()
			t.Fatalf("trojan.New: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := client.DialContext(ctx, "tcp", virtualEchoTarget)
		if err != nil {
			stopEng()
			t.Fatalf("trojan DialContext: %v", err)
		}
		payload := []byte("hello-trojan-through-engine")
		if _, err := conn.Write(payload); err != nil {
			_ = conn.Close()
			stopEng()
			t.Fatalf("trojan Write: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			_ = conn.Close()
			stopEng()
			t.Fatalf("trojan ReadFull: %v", err)
		}
		_ = conn.Close()
		if !bytes.Equal(got, payload) {
			stopEng()
			t.Fatalf("trojan echo mismatch: got %q, want %q", got, payload)
		}

		// Raw TLS HTTP probe -> spliced to fallback mock site.
		tlsConn, err := tls.Dial("tcp", srvAddr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			stopEng()
			t.Fatalf("tls.Dial probe: %v", err)
		}
		reqStr := "GET / HTTP/1.1\r\nHost: trojan.test\r\nConnection: close\r\n\r\n"
		if _, err := io.WriteString(tlsConn, reqStr); err != nil {
			_ = tlsConn.Close()
			stopEng()
			t.Fatalf("write HTTP probe: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
		if err != nil {
			_ = tlsConn.Close()
			stopEng()
			t.Fatalf("ReadResponse from fallback: %v", err)
		}
		fbBody, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = tlsConn.Close()
		if err != nil || string(fbBody) != mockFallbackBody {
			stopEng()
			t.Fatalf("fallback body mismatch: err=%v got=%q want=%q", err, string(fbBody), mockFallbackBody)
		}

		// Invalid password -> spliced to fallback mock site (HTTP server returns 400 Bad Request for Trojan header).
		wrongClient, err := trojan.New(trojan.Config{
			Addr:               srvAddr,
			Password:           "wrong-trojan-password",
			TLS:                true,
			ServerName:         "trojan.test",
			InsecureSkipVerify: true,
		})
		if err != nil {
			stopEng()
			t.Fatalf("trojan.New wrongClient: %v", err)
		}
		echoBeforeWrong := echoConns.Load()
		badConn, err := wrongClient.DialContext(ctx, "tcp", virtualEchoTarget)
		if err != nil {
			stopEng()
			t.Fatalf("wrongClient DialContext: %v", err)
		}
		_, _ = io.WriteString(badConn, reqStr)
		badResp, _ := io.ReadAll(badConn)
		_ = badConn.Close()
		if !strings.Contains(string(badResp), "400 Bad Request") {
			stopEng()
			t.Fatalf("expected invalid password to splice to fallback HTTP site (400 Bad Request), got %q", string(badResp))
		}
		if echoConns.Load() != echoBeforeWrong {
			stopEng()
			t.Fatalf("expected invalid password not to reach echo server")
		}

		// ControlAPIAddr port 9091 blocked.
		assertClientTargetBlocked(t, func(ctx context.Context, addr string) (net.Conn, error) {
			return client.DialContext(ctx, "tcp", addr)
		}, "127.0.0.1:9091")
		stopEng()

		// Part B: DefaultRegistry real SSRF guard blocks loopback & metadata.
		echoBeforeSSRF := echoConns.Load()
		ssrfEng, err := trectacore.New(newTrojanCfg(), trectacore.WithInboundRegistry(inReg))
		if err != nil {
			t.Fatalf("trectacore.New (trojan ssrf): %v", err)
		}
		ssrfAddrs, stopSSRFEng := startEngineAndWait(t, ssrfEng, 1)
		defer stopSSRFEng()

		d := ssrfEng.Dialer()
		for _, target := range []string{echoAddr, "169.254.169.254:80", "127.0.0.1:9091"} {
			c, err := d.DialContext(context.Background(), "tcp", target)
			if !errors.Is(err, ssrf.ErrBlocked) {
				if c != nil {
					_ = c.Close()
				}
				t.Errorf("trojan Engine DialContext(%s) = %v, want ssrf.ErrBlocked", target, err)
			}
		}

		ssrfClient, err := trojan.New(trojan.Config{
			Addr:               ssrfAddrs[0],
			Password:           trojanPassword,
			TLS:                true,
			ServerName:         "trojan.test",
			InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatalf("trojan.New ssrfClient: %v", err)
		}
		assertClientTargetBlocked(t, func(ctx context.Context, addr string) (net.Conn, error) {
			return ssrfClient.DialContext(ctx, "tcp", addr)
		}, echoAddr)
		if echoConns.Load() != echoBeforeSSRF {
			t.Fatalf("expected echo server not to receive SSRF-blocked trojan connection")
		}
	})

	t.Run("SS2022FullRoundTripAndSSRF", func(t *testing.T) {
		const method = "2022-blake3-aes-128-gcm"
		pskRaw := make([]byte, 16)
		if _, err := rand.Read(pskRaw); err != nil {
			t.Fatalf("rand.Read: %v", err)
		}
		psk := base64.StdEncoding.EncodeToString(pskRaw)

		echoAddr, echoConns, stopEcho := startE2ETCPEchoServer(t)
		defer stopEcho()

		inReg := presets.DefaultInboundRegistry()
		xtransports.RegisterInboundAll(inReg)

		newSSCfg := func() *trectacore.Config {
			cfg := trectacore.DefaultConfig()
			cfg.ControlAPIAddr = "127.0.0.1:9091"
			cfg.DefaultOutbound = "direct"
			cfg.Listeners = []trectacore.ListenerConfig{
				{
					Name:         "ss2022-in",
					Type:         "ss2022",
					Listen:       reserveDualPort(t),
					Method:       method,
					PreSharedKey: psk,
				},
			}
			return cfg
		}

		// Part A: Full TCP round-trip + ControlAPI port block.
		const virtualEchoTarget = "93.184.216.34:80"
		eng, err := trectacore.New(newSSCfg(),
			trectacore.WithInboundRegistry(inReg),
			trectacore.WithTransportRegistry(newRedirectingTransportRegistry(virtualEchoTarget, echoAddr)),
		)
		if err != nil {
			t.Fatalf("trectacore.New (ss2022 round-trip): %v", err)
		}
		addrs, stopEng := startEngineAndWait(t, eng, 1)

		client, err := ss2022.New(ss2022.Config{
			Addr:         addrs[0],
			Method:       method,
			PreSharedKey: psk,
		})
		if err != nil {
			stopEng()
			t.Fatalf("ss2022.New: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := client.DialContext(ctx, "tcp", virtualEchoTarget)
		if err != nil {
			stopEng()
			t.Fatalf("ss2022 DialContext: %v", err)
		}
		payload := []byte("hello-ss2022-through-engine")
		if _, err := conn.Write(payload); err != nil {
			_ = conn.Close()
			stopEng()
			t.Fatalf("ss2022 Write: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			_ = conn.Close()
			stopEng()
			t.Fatalf("ss2022 ReadFull: %v", err)
		}
		_ = conn.Close()
		if !bytes.Equal(got, payload) {
			stopEng()
			t.Fatalf("ss2022 echo mismatch: got %q, want %q", got, payload)
		}

		assertClientTargetBlocked(t, func(ctx context.Context, addr string) (net.Conn, error) {
			return client.DialContext(ctx, "tcp", addr)
		}, "127.0.0.1:9091")
		stopEng()

		// Part B: DefaultRegistry real SSRF guard blocks loopback, metadata, and ControlAPIAddr.
		echoBeforeSSRF := echoConns.Load()
		ssrfEng, err := trectacore.New(newSSCfg(), trectacore.WithInboundRegistry(inReg))
		if err != nil {
			t.Fatalf("trectacore.New (ss2022 ssrf): %v", err)
		}
		ssrfAddrs, stopSSRFEng := startEngineAndWait(t, ssrfEng, 1)
		defer stopSSRFEng()

		d := ssrfEng.Dialer()
		for _, target := range []string{echoAddr, "169.254.169.254:80", "127.0.0.1:9091"} {
			c, err := d.DialContext(context.Background(), "tcp", target)
			if !errors.Is(err, ssrf.ErrBlocked) {
				if c != nil {
					_ = c.Close()
				}
				t.Errorf("ss2022 Engine DialContext(%s) = %v, want ssrf.ErrBlocked", target, err)
			}
		}

		ssrfClient, err := ss2022.New(ss2022.Config{
			Addr:         ssrfAddrs[0],
			Method:       method,
			PreSharedKey: psk,
		})
		if err != nil {
			t.Fatalf("ss2022.New ssrfClient: %v", err)
		}
		assertClientTargetBlocked(t, func(ctx context.Context, addr string) (net.Conn, error) {
			return ssrfClient.DialContext(ctx, "tcp", addr)
		}, echoAddr)
		if echoConns.Load() != echoBeforeSSRF {
			t.Fatalf("expected echo server not to receive SSRF-blocked ss2022 connection")
		}
	})
}
