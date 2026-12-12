package trectacore_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/ssrf"
)

type mockEchoListenerServer struct {
	name     string
	mu       sync.Mutex
	addr     string
	ln       net.Listener
	shutdown atomic.Bool
	served   atomic.Bool
	ready    chan struct{}
	once     sync.Once
}

func newMockEchoListenerServer(name string) *mockEchoListenerServer {
	return &mockEchoListenerServer{
		name:  name,
		ready: make(chan struct{}),
	}
}

func (s *mockEchoListenerServer) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	s.addr = ln.Addr().String()
	s.mu.Unlock()
	s.served.Store(true)
	s.once.Do(func() { close(s.ready) })

	for {
		c, err := ln.Accept()
		if err != nil {
			if s.shutdown.Load() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func(conn net.Conn) {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		}(c)
	}
}

func (s *mockEchoListenerServer) Shutdown(ctx context.Context) error {
	s.shutdown.Store(true)
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *mockEchoListenerServer) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

func waitForListenerCount(t *testing.T, eng *trectacore.Engine, want int) []string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		addrs := eng.ListenerAddrs()
		if len(addrs) == want {
			return addrs
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d listeners, got %v", want, eng.ListenerAddrs())
	return nil
}

func assertTCPPortEcho(t *testing.T, addr, payload string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write %s: %v", addr, err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read %s: %v", addr, err)
	}
	if string(got) != payload {
		t.Fatalf("echo from %s = %q, want %q", addr, got, payload)
	}
}

func assertTCPPortClosed(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected port %s to be closed after reload", addr)
}

func TestEngineCustomRegistryListenAndServeAndReload(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "mixed-target-ok")
	}))
	defer target.Close()

	var (
		mu      sync.Mutex
		servers = make(map[string]*mockEchoListenerServer)
	)

	reg := trectacore.DefaultInboundRegistry()
	if !reg.Has("mixed") || !reg.Has("http") {
		t.Fatal("expected DefaultInboundRegistry to include mixed and http")
	}
	reg.Register("reverse-egress", func(spec inbound.Spec) (inbound.ListenerServer, error) {
		srv := newMockEchoListenerServer(spec.Name)
		mu.Lock()
		servers[spec.Name] = srv
		mu.Unlock()
		return srv, nil
	})

	cfg1 := trectacore.DefaultConfig()
	cfg1.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg1.Listeners = []trectacore.ListenerConfig{
		{Name: "kept-mixed", Type: "mixed", Listen: "127.0.0.1:0"},
		{Name: "old-echo", Type: "reverse-egress", Listen: "127.0.0.1:0"},
	}

	eng, err := trectacore.New(cfg1, trectacore.WithInboundRegistry(reg))
	if err != nil {
		t.Fatalf("trectacore.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- eng.ListenAndServe(ctx)
	}()

	addrs1 := waitForListenerCount(t, eng, 2)

	mu.Lock()
	oldEcho := servers["old-echo"]
	mu.Unlock()
	if oldEcho == nil {
		t.Fatal("mock-echo factory was not invoked for old-echo")
	}
	select {
	case <-oldEcho.ready:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for old-echo Serve")
	}
	oldEchoAddr := oldEcho.Addr()

	var mixedAddr string
	for _, a := range addrs1 {
		if a != oldEchoAddr {
			mixedAddr = a
			break
		}
	}
	if mixedAddr == "" {
		t.Fatalf("could not identify mixed listener addr from %v (oldEcho=%s)", addrs1, oldEchoAddr)
	}

	// Verify both listeners work before reload.
	assertTCPPortEcho(t, oldEchoAddr, "ping-old-echo")

	proxyURL, _ := url.Parse("http://" + mixedAddr)
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}
	resp, err := httpClient.Get(target.URL + "/before")
	if err != nil {
		t.Fatalf("mixed HTTP GET before reload: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "mixed-target-ok" {
		t.Fatalf("unexpected mixed response before reload: %d %q", resp.StatusCode, body)
	}

	// Hot-reload: keep "kept-mixed", remove "old-echo", add "new-echo".
	cfg2 := trectacore.DefaultConfig()
	cfg2.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg2.Listeners = []trectacore.ListenerConfig{
		{Name: "kept-mixed", Type: "mixed", Listen: "127.0.0.1:0"},
		{Name: "new-echo", Type: "reverse-egress", Listen: "127.0.0.1:0"},
	}
	if err := eng.Reload(cfg2); err != nil {
		t.Fatalf("Engine.Reload: %v", err)
	}

	mu.Lock()
	newEcho := servers["new-echo"]
	mu.Unlock()
	if newEcho == nil {
		t.Fatal("mock-echo factory was not invoked for new-echo on Reload")
	}
	select {
	case <-newEcho.ready:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for new-echo Serve after Reload")
	}
	newEchoAddr := newEcho.Addr()

	addrs2 := waitForListenerCount(t, eng, 2)
	if !slices.Contains(addrs2, mixedAddr) {
		t.Fatalf("unchanged kept-mixed addr %s missing after Reload: %v", mixedAddr, addrs2)
	}
	if !slices.Contains(addrs2, newEchoAddr) {
		t.Fatalf("new-echo addr %s missing after Reload: %v", newEchoAddr, addrs2)
	}
	if slices.Contains(addrs2, oldEchoAddr) {
		t.Fatalf("removed old-echo addr %s still present after Reload: %v", oldEchoAddr, addrs2)
	}
	if !oldEcho.shutdown.Load() {
		t.Fatal("expected old-echo ListenerServer.Shutdown to be called")
	}
	assertTCPPortClosed(t, oldEchoAddr)
	assertTCPPortEcho(t, newEchoAddr, "ping-new-echo")

	// Unchanged mixed listener must still work seamlessly.
	resp2, err := httpClient.Get(target.URL + "/after")
	if err != nil {
		t.Fatalf("mixed HTTP GET after reload: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "mixed-target-ok" {
		t.Fatalf("unexpected mixed response after reload: %d %q", resp2.StatusCode, body2)
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutdownCancel()
	if err := eng.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Engine.Shutdown: %v", err)
	}

	select {
	case err := <-listenErrCh:
		if err != nil {
			t.Fatalf("ListenAndServe returned error on Shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ListenAndServe did not exit on Engine.Shutdown")
	}

	if !newEcho.shutdown.Load() {
		t.Fatal("expected new-echo to be shut down cleanly")
	}
	if got := eng.ListenerAddrs(); len(got) != 0 {
		t.Fatalf("expected 0 active listener addrs after Shutdown, got %v", got)
	}
}

func TestEngineServeListenerCustomType(t *testing.T) {
	reg := trectacore.DefaultInboundRegistry()
	srv := newMockEchoListenerServer("direct-serve")
	reg.Register("mock-direct", func(spec inbound.Spec) (inbound.ListenerServer, error) {
		return srv, nil
	})

	eng, err := trectacore.New(trectacore.DefaultConfig(), trectacore.WithInboundRegistry(reg))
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

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- eng.ServeListener(trectacore.ListenerConfig{
			Name: "direct-serve",
			Type: "mock-direct",
		}, ln)
	}()

	select {
	case <-srv.ready:
	case <-time.After(3 * time.Second):
		t.Fatal("ServeListener did not start custom ListenerServer")
	}

	if !slices.Contains(eng.ListenerAddrs(), ln.Addr().String()) {
		t.Fatalf("ListenerAddrs() = %v, missing %s", eng.ListenerAddrs(), ln.Addr().String())
	}
	assertTCPPortEcho(t, ln.Addr().String(), "serve-listener-ok")

	if err := eng.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case err := <-serveErrCh:
		if err != nil {
			t.Fatalf("ServeListener error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeListener did not exit on Shutdown")
	}
}

func TestHardenPublicServerConfigAndEngineSSRFBlocking(t *testing.T) {
	t.Run("HardenPublicServerConfigMutatesPolicyAndTrustHeaders", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		cfg.ControlAPIAddr = "127.0.0.1:9091"
		cfg.SSRF.DenyPrivateNetworks = false
		cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
		cfg.Listeners = []trectacore.ListenerConfig{
			{
				Name:           "public-https",
				Type:           "https-proxy",
				Listen:         "0.0.0.0:443",
				TrustProxyHdrs: true,
			},
			{
				Name:           "internal-mixed",
				Type:           "mixed",
				Listen:         "127.0.0.1:1080",
				TrustProxyHdrs: true,
			},
		}

		if err := trectacore.HardenPublicServerConfig(cfg); err != nil {
			t.Fatalf("HardenPublicServerConfig: %v", err)
		}
		if !cfg.SSRF.DenyPrivateNetworks {
			t.Fatal("expected SSRF.DenyPrivateNetworks = true")
		}
		if !slices.Contains(cfg.SSRF.DenyPorts, 9091) {
			t.Fatalf("expected SSRF.DenyPorts to include 9091, got %v", cfg.SSRF.DenyPorts)
		}
		if cfg.Listeners[0].TrustProxyHdrs {
			t.Fatal("expected public listener TrustProxyHdrs to be forced false")
		}
		if !cfg.Listeners[1].TrustProxyHdrs {
			t.Fatal("expected non-public listener TrustProxyHdrs to remain unchanged")
		}
	})

	t.Run("PublicVPSProfileBlocksLoopbackMetadataAndControlAPI", func(t *testing.T) {
		// Start a real loopback HTTP server so any unblocked dial would succeed.
		loopbackTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "should-not-reach")
		}))
		defer loopbackTarget.Close()
		loopbackAddr := loopbackTarget.Listener.Addr().String()

		reg := trectacore.DefaultInboundRegistry()
		reg.Register("https-proxy", func(spec inbound.Spec) (inbound.ListenerServer, error) {
			return newMockEchoListenerServer(spec.Name), nil
		})

		// Deliberately attempt to allow 127.0.0.1/32; presence of public "https-proxy"
		// listener triggers automatic public-VPS hardening in Engine.
		cfg := trectacore.DefaultConfig()
		cfg.ControlAPIAddr = "127.0.0.1:9091"
		cfg.SSRF.DenyPrivateNetworks = false
		cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
		cfg.Listeners = []trectacore.ListenerConfig{
			{Name: "public-edge", Type: "https-proxy", Listen: "127.0.0.1:0"},
			{Name: "local-mixed", Type: "mixed", Listen: "127.0.0.1:0"},
		}

		eng, err := trectacore.New(cfg, trectacore.WithInboundRegistry(reg))
		if err != nil {
			t.Fatalf("trectacore.New: %v", err)
		}
		defer func() {
			_ = eng.Shutdown(context.Background())
		}()

		// Also expose a mixed listener via ServeListener for CONNECT checks.
		mixedLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		go func() {
			_ = eng.ServeListener(trectacore.ListenerConfig{Name: "proxy", Type: "mixed"}, mixedLn)
		}()

		d := eng.Dialer()
		dialTargets := []string{
			loopbackAddr,
			"127.0.0.1:9091",
			"169.254.169.254:80",
			"1.1.1.1:9091",
		}
		for _, target := range dialTargets {
			c, err := d.DialContext(context.Background(), "tcp", target)
			if !errors.Is(err, ssrf.ErrBlocked) {
				if c != nil {
					_ = c.Close()
				}
				t.Errorf("DialContext(%s) = %v, want ssrf.ErrBlocked", target, err)
			}
		}

		connectTargets := []string{
			loopbackAddr,
			"127.0.0.1:9091",
			"169.254.169.254:80",
			"1.1.1.1:9091",
		}
		for _, target := range connectTargets {
			conn, err := net.DialTimeout("tcp", mixedLn.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatalf("dial mixed proxy: %v", err)
			}
			_, err = io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
			if err != nil {
				_ = conn.Close()
				t.Fatalf("write CONNECT %s: %v", target, err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			_ = conn.Close()
			if err != nil {
				t.Fatalf("ReadResponse CONNECT %s: %v", target, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("CONNECT %s status = %d, want 403 Forbidden", target, resp.StatusCode)
			}
		}
	})
}

func TestInboundSpecAllowLegacyProtocolsDefaults(t *testing.T) {
	localSpec := trectacore.InboundSpec(trectacore.ListenerConfig{
		Name:   "local-mixed",
		Type:   "mixed",
		Listen: "127.0.0.1:1080",
	}, nil, nil)
	if !localSpec.AllowLegacyProtocols {
		t.Fatal("expected local unauthenticated mixed spec to have AllowLegacyProtocols=true")
	}

	authSpec := trectacore.InboundSpec(trectacore.ListenerConfig{
		Name:   "auth-mixed",
		Type:   "mixed",
		Listen: "127.0.0.1:1080",
		Auth:   &trectacore.ListenerAuthConfig{Required: true, Tokens: []string{"tok"}},
	}, nil, nil)
	if authSpec.AllowLegacyProtocols {
		t.Fatal("expected authenticated mixed spec to have AllowLegacyProtocols=false")
	}

	tlsSpec := trectacore.InboundSpec(trectacore.ListenerConfig{
		Name:   "tls-mixed",
		Type:   "mixed",
		Listen: "127.0.0.1:1080",
		TLS:    &trectacore.ListenerTLSConfig{Enabled: true},
	}, nil, nil)
	if tlsSpec.AllowLegacyProtocols {
		t.Fatal("expected TLS-enabled mixed spec to have AllowLegacyProtocols=false")
	}

	publicSpec := trectacore.InboundSpec(trectacore.ListenerConfig{
		Name:   "public-mixed",
		Type:   "mixed",
		Listen: "0.0.0.0:1080",
	}, nil, nil)
	if publicSpec.AllowLegacyProtocols {
		t.Fatal("expected public mixed spec to have AllowLegacyProtocols=false")
	}
}

func TestEngineTunnelRevokeAndGracefulDrain(t *testing.T) {
	// Start a TCP echo server that keeps connections open until client closes.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen echo: %v", err)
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
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Listeners = []trectacore.ListenerConfig{
		{
			Name:   "auth-mixed",
			Type:   "mixed",
			Listen: "127.0.0.1:0",
			Auth: &trectacore.ListenerAuthConfig{
				Required: true,
				Users: []trectacore.ListenerUserConfig{
					{ID: "tenant-1", Username: "u1", Password: "p1"},
					{ID: "tenant-2", Username: "u2", Password: "p2"},
				},
			},
		},
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("trectacore.New: %v", err)
	}

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen proxy: %v", err)
	}
	go func() { _ = eng.ServeListener(cfg.Listeners[0], proxyLn) }()

	dialConnect := func(user, pass string) net.Conn {
		conn, err := net.DialTimeout("tcp", proxyLn.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		req := "CONNECT " + echoLn.Addr().String() + " HTTP/1.1\r\n" +
			"Host: " + echoLn.Addr().String() + "\r\n" +
			"Proxy-Authorization: Basic " + auth + "\r\n\r\n"
		if _, err := io.WriteString(conn, req); err != nil {
			_ = conn.Close()
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = conn.Close()
			t.Fatalf("ReadResponse: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}
		return conn
	}

	c1 := dialConnect("u1", "p1")
	defer c1.Close()
	c2 := dialConnect("u2", "p2")
	defer c2.Close()

	// Verify both tunnels work.
	if _, err := io.WriteString(c1, "ping1"); err != nil {
		t.Fatalf("write c1: %v", err)
	}
	b1 := make([]byte, 5)
	if _, err := io.ReadFull(c1, b1); err != nil || string(b1) != "ping1" {
		t.Fatalf("read c1 = %q, err=%v", b1, err)
	}

	// Revoke tenant-1 only; c1 should close immediately while c2 stays alive.
	if revoked := eng.RevokeTenant("tenant-1", "127.0.0.1"); revoked != 1 {
		t.Fatalf("RevokeTenant = %d, want 1", revoked)
	}
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	var tmp [1]byte
	if _, err := c1.Read(tmp[:]); err == nil {
		t.Fatalf("expected c1 to be closed after RevokeTenant")
	}

	if _, err := io.WriteString(c2, "ping2"); err != nil {
		t.Fatalf("write c2 after tenant-1 revoke: %v", err)
	}
	b2 := make([]byte, 5)
	if _, err := io.ReadFull(c2, b2); err != nil || string(b2) != "ping2" {
		t.Fatalf("read c2 = %q, err=%v", b2, err)
	}

	// Shutdown with a short deadline should wait up to deadline and then force-close c2.
	shutCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	_ = eng.Shutdown(shutCtx)

	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c2.Read(tmp[:]); err == nil || !strings.Contains(err.Error(), "EOF") && !errors.Is(err, io.EOF) {
		// On Windows/Linux, closed peer returns EOF or connection reset.
		if err == nil {
			t.Fatalf("expected c2 to be closed after Shutdown drain")
		}
	}
}
