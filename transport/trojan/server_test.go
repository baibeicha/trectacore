package trojan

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

	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/ssrf"
)

func selfSignedPEM(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "trojan.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"trojan.test", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBlock), string(keyBlock)
}

type mockInboundBackend struct {
	mu          sync.Mutex
	dialRecords []struct {
		subj    pipeline.Subject
		network string
		addr    string
	}
	packetSubjs []pipeline.Subject

	onDialTarget func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	onDialPacket func(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}

func (b *mockInboundBackend) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func (b *mockInboundBackend) DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
	b.mu.Lock()
	b.dialRecords = append(b.dialRecords, struct {
		subj    pipeline.Subject
		network string
		addr    string
	}{subj: subj, network: network, addr: addr})
	b.mu.Unlock()

	if b.onDialTarget != nil {
		return b.onDialTarget(ctx, subj, network, addr)
	}
	return net.DialTimeout(network, addr, 3*time.Second)
}

func (b *mockInboundBackend) DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error) {
	b.mu.Lock()
	b.packetSubjs = append(b.packetSubjs, subj)
	b.mu.Unlock()

	if b.onDialPacket != nil {
		return b.onDialPacket(ctx, subj)
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

func startTrojanInboundServer(t *testing.T, srv *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Serve did not exit on Shutdown")
		}
	})
	return ln.Addr().String()
}

func startTCPEchoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo tcp listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startUDPEchoTarget(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo udp listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestTrojanServerTCPRoundTripAndRegistry(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t)
	echoAddr := startTCPEchoTarget(t)
	backend := &mockInboundBackend{}

	reg := inbound.NewRegistry()
	RegisterInbound(reg)
	if !reg.Has("trojan") {
		t.Fatal("expected trojan inbound to be registered")
	}

	ls, err := reg.Build(inbound.Spec{
		Type:    "trojan",
		Backend: backend,
		Users: []inbound.UserSpec{
			{ID: "alice", Password: "alice-password", Tags: map[string]string{"plan": "pro"}},
		},
		TLS: &inbound.TLSSpec{
			CertPEM: certPEM,
			KeyPEM:  keyPEM,
			ALPN:    []string{"http/1.1"},
		},
	})
	if err != nil {
		t.Fatalf("Registry.Build: %v", err)
	}
	srv := ls.(*Server)
	srvAddr := startTrojanInboundServer(t, srv)

	client, err := New(Config{
		Addr:               srvAddr,
		Password:           "alice-password",
		TLS:                true,
		ServerName:         "trojan.test",
		ALPN:               []string{"http/1.1"},
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("trojan.New: %v", err)
	}

	conn, err := client.DialContext(context.Background(), "tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	defer conn.Close()

	payload := []byte("hello trojan server inbound round-trip")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("TCP echo mismatch: got %q want %q", got, payload)
	}

	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.dialRecords) != 1 {
		t.Fatalf("expected 1 dial record, got %d", len(backend.dialRecords))
	}
	rec := backend.dialRecords[0]
	if rec.subj.ID != "alice" || rec.subj.AuthMethod != "trojan" || rec.subj.Tags["plan"] != "pro" {
		t.Fatalf("unexpected subject: %+v", rec.subj)
	}
	if rec.network != "tcp" || rec.addr != echoAddr {
		t.Fatalf("unexpected target: %s %s", rec.network, rec.addr)
	}
}

func TestTrojanServerUDPRoundTrip(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t)
	udpEchoAddr := startUDPEchoTarget(t)
	backend := &mockInboundBackend{}

	srv, err := NewServer(ServerConfig{
		Password: "udp-secret-password",
		Backend:  backend,
		TLS: &inbound.TLSSpec{
			Enabled: true,
			CertPEM: certPEM,
			KeyPEM:  keyPEM,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srvAddr := startTrojanInboundServer(t, srv)

	client, err := New(Config{
		Addr:               srvAddr,
		Password:           "udp-secret-password",
		TLS:                true,
		ServerName:         "trojan.test",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("trojan.New: %v", err)
	}

	pc, err := client.DialPacket(context.Background(), "")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer pc.Close()

	dst, err := net.ResolveUDPAddr("udp", udpEchoAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	msg := []byte("trojan-udp-roundtrip-packet")
	if _, err := pc.WriteTo(msg, dst); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}

	buf := make([]byte, 1024)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, src, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("UDP echo mismatch: got %q want %q", buf[:n], msg)
	}
	if src.String() != udpEchoAddr {
		t.Fatalf("unexpected UDP source addr: got %q want %q", src.String(), udpEchoAddr)
	}
}

func TestTrojanServerWebSocketRoundTrip(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t)
	echoAddr := startTCPEchoTarget(t)
	backend := &mockInboundBackend{}

	srv, err := NewServer(ServerConfig{
		Password: "ws-secret-password",
		Backend:  backend,
		TLS: &inbound.TLSSpec{
			Enabled: true,
			CertPEM: certPEM,
			KeyPEM:  keyPEM,
		},
		Transport: &inbound.TransportSpec{
			Type: "ws",
			Path: "/trojan-ws",
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srvAddr := startTrojanInboundServer(t, srv)

	client, err := New(Config{
		Addr:               srvAddr,
		Password:           "ws-secret-password",
		TLS:                true,
		ServerName:         "trojan.test",
		InsecureSkipVerify: true,
		Transport:          "ws",
		Path:               "/trojan-ws",
	})
	if err != nil {
		t.Fatalf("trojan.New: %v", err)
	}

	conn, err := client.DialContext(context.Background(), "tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialContext WS: %v", err)
	}
	defer conn.Close()

	msg := []byte("trojan-ws-roundtrip-data")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("WS echo mismatch: got %q want %q", got, msg)
	}
}

func TestTrojanServerTransparentFallback(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t)
	const mockBody = "<html><body>Mock Camouflage Website</body></html>"

	var fallbackHits atomic.Int32
	mockSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, mockBody)
	}))
	defer mockSite.Close()
	fbAddr := strings.TrimPrefix(mockSite.URL, "http://")

	var backendDials atomic.Int32
	backend := &mockInboundBackend{
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			backendDials.Add(1)
			return nil, errors.New("should not dial backend")
		},
	}

	srv, err := NewServer(ServerConfig{
		Password: "real-secret-password",
		Backend:  backend,
		TLS: &inbound.TLSSpec{
			Enabled: true,
			CertPEM: certPEM,
			KeyPEM:  keyPEM,
		},
		Fallback: &inbound.FallbackSpec{
			Addr: fbAddr,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srvAddr := startTrojanInboundServer(t, srv)

	// 1. Direct HTTPS probe (not a Trojan header) -> spliced to fallback HTTP site.
	tlsConn, err := tls.Dial("tcp", srvAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial probe: %v", err)
	}
	reqStr := "GET / HTTP/1.1\r\nHost: trojan.test\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		t.Fatalf("write HTTP probe: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		_ = tlsConn.Close()
		t.Fatalf("ReadResponse from fallback: %v", err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = tlsConn.Close()
	if err != nil {
		t.Fatalf("ReadAll fallback body: %v", err)
	}
	if string(bodyBytes) != mockBody {
		t.Fatalf("fallback body mismatch: got %q want %q", string(bodyBytes), mockBody)
	}

	// 2. Trojan client with wrong password sending an HTTP request inside -> spliced to fallback site.
	wrongClient, err := New(Config{
		Addr:               srvAddr,
		Password:           "wrong-password",
		TLS:                true,
		ServerName:         "trojan.test",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("trojan.New wrongClient: %v", err)
	}
	badConn, err := wrongClient.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("wrongClient DialContext: %v", err)
	}
	if _, err := io.WriteString(badConn, reqStr); err != nil {
		t.Fatalf("write via wrongClient: %v", err)
	}
	// Fallback server receives 56-byte wrong hex + "\r\n" + cmd + addr + "\r\n" + HTTP request
	// (which is invalid HTTP request line for Go net/http, returning 400 Bad Request, OR closed).
	// Verify fallback server actually received the connection and backend was never called.
	_, _ = io.ReadAll(badConn)
	_ = badConn.Close()

	if backendDials.Load() != 0 {
		t.Fatalf("expected 0 backend dials on wrong password / probe, got %d", backendDials.Load())
	}
	if fallbackHits.Load() < 1 {
		t.Fatalf("expected fallback mock site to be hit, got %d", fallbackHits.Load())
	}
}

func TestTrojanServerStaticHTMLFallback(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t)
	const staticBody = "<h1>Welcome</h1>"

	srv, err := NewServer(ServerConfig{
		Password: "secret",
		Backend:  &mockInboundBackend{},
		TLS: &inbound.TLSSpec{
			Enabled: true,
			CertPEM: certPEM,
			KeyPEM:  keyPEM,
		},
		Fallback: &inbound.FallbackSpec{
			StaticHTML: staticBody,
			StatusCode: http.StatusOK,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srvAddr := startTrojanInboundServer(t, srv)

	tlsConn, err := tls.Dial("tcp", srvAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer tlsConn.Close()
	_, _ = io.WriteString(tlsConn, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(got) != staticBody {
		t.Fatalf("static fallback mismatch: status=%d body=%q", resp.StatusCode, string(got))
	}
}

func TestTrojanServerSSRFBlock(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t)
	guard, err := ssrf.NewGuard(ssrf.Policy{
		DenyPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	var dialTargetCalls atomic.Int32
	var udpWriteCalls atomic.Int32
	backend := &mockInboundBackend{
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			dialTargetCalls.Add(1)
			return nil, errors.New("should be blocked by ssrf guard")
		},
		onDialPacket: func(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			return &countingPacketConn{PacketConn: pc, writes: &udpWriteCalls}, nil
		},
	}

	srv, err := NewServer(ServerConfig{
		Password: "ssrf-test-password",
		Backend:  backend,
		Guard:    guard,
		TLS: &inbound.TLSSpec{
			Enabled: true,
			CertPEM: certPEM,
			KeyPEM:  keyPEM,
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srvAddr := startTrojanInboundServer(t, srv)

	client, err := New(Config{
		Addr:               srvAddr,
		Password:           "ssrf-test-password",
		TLS:                true,
		ServerName:         "trojan.test",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("trojan.New: %v", err)
	}

	// TCP SSRF targets: 127.0.0.1 and 169.254.169.254
	for _, target := range []string{"127.0.0.1:80", "169.254.169.254:80"} {
		c, err := client.DialContext(context.Background(), "tcp", target)
		if err == nil {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			var buf [16]byte
			_, rerr := c.Read(buf[:])
			_ = c.Close()
			if rerr == nil {
				t.Fatalf("expected SSRF block (EOF/error) for TCP target %s", target)
			}
		}
	}
	if dialTargetCalls.Load() != 0 {
		t.Fatalf("expected 0 DialTarget calls for SSRF-blocked TCP targets, got %d", dialTargetCalls.Load())
	}

	// UDP SSRF targets: 127.0.0.1 and 169.254.169.254
	pc, err := client.DialPacket(context.Background(), "")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer pc.Close()
	for _, ipStr := range []string{"127.0.0.1", "169.254.169.254"} {
		dst := &net.UDPAddr{IP: net.ParseIP(ipStr), Port: 53}
		if _, err := pc.WriteTo([]byte("blocked-udp"), dst); err != nil {
			t.Fatalf("WriteTo %s: %v", ipStr, err)
		}
	}
	time.Sleep(150 * time.Millisecond)
	if udpWriteCalls.Load() != 0 {
		t.Fatalf("expected 0 outbound UDP WriteTo calls for SSRF-blocked destinations, got %d", udpWriteCalls.Load())
	}
}

type countingPacketConn struct {
	net.PacketConn
	writes *atomic.Int32
}

func (c *countingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writes.Add(1)
	return c.PacketConn.WriteTo(p, addr)
}

func TestServerConfigRequireClientCertWithoutCAReturnsError(t *testing.T) {
	certPEM, keyPEM := selfSignedPEM(t)
	_, err := NewServer(ServerConfig{
		Password: "pw",
		Backend:  &mockInboundBackend{},
		TLS: &inbound.TLSSpec{
			Enabled:           true,
			CertPEM:           certPEM,
			KeyPEM:            keyPEM,
			RequireClientCert: true,
		},
	})
	if err == nil {
		t.Fatal("expected error when RequireClientCert is true without ClientCA or ClientCAPEM")
	}
}

type trojanDeadlineConn struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Time
}

func (c *trojanDeadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func TestTrojanServerHandshakeDeadline(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		Password: "pw",
		Backend:  &mockInboundBackend{},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	c1, c2 := net.Pipe()
	dc := &trojanDeadlineConn{Conn: c1}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.handleConn(context.Background(), dc)
	}()
	_ = c2.Close()
	<-done

	dc.mu.Lock()
	defer dc.mu.Unlock()
	if len(dc.deadlines) == 0 || dc.deadlines[0].IsZero() {
		t.Fatalf("expected non-zero handshake SetReadDeadline, got %v", dc.deadlines)
	}
}
