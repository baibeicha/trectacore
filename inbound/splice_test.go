package inbound

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/pipeline"
)

func TestPeekConnDrainAndUnwrapTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	srvConnCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvConnCh <- c
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cli.Close()

	srv := <-srvConnCh
	defer srv.Close()

	if _, err := io.WriteString(cli, "hello-peek"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	_ = cli.Close()

	pc := NewPeekConn(srv)
	peeked, err := pc.Peek(5)
	if err != nil {
		t.Fatalf("Peek: %v", err)
	}
	if string(peeked) != "hello" {
		t.Fatalf("Peek = %q, want %q", peeked, "hello")
	}

	// Buffered > 0 -> UnwrapTCP must return false.
	if tcp, ok := pc.UnwrapTCP(); ok || tcp != nil {
		t.Fatalf("expected UnwrapTCP false while buffered > 0, got (%v, %v)", tcp, ok)
	}

	var drained bytes.Buffer
	n, err := pc.DrainBuffered(&drained)
	if err != nil {
		t.Fatalf("DrainBuffered: %v", err)
	}
	if n == 0 || !strings.HasPrefix(drained.String(), "hello") {
		t.Fatalf("DrainBuffered wrote %d bytes (%q)", n, drained.String())
	}

	// Now Buffered() == 0 -> UnwrapTCP must return (*net.TCPConn, true).
	tcp, ok := pc.UnwrapTCP()
	if !ok || tcp == nil {
		t.Fatalf("expected UnwrapTCP true after DrainBuffered, got (%v, %v)", tcp, ok)
	}

	// trackedConn.Unwrap should also allow unwrapping to *net.TCPConn.
	tc := newTrackedConn(pc)
	if tc.Unwrap() != pc {
		t.Fatalf("trackedConn.Unwrap did not return inner PeekConn")
	}
	if unwrapped, ok := unwrapTCPConn(tc); !ok || unwrapped != tcp {
		t.Fatalf("unwrapTCPConn(trackedConn) = (%v, %v), want (%v, true)", unwrapped, ok, tcp)
	}

	// Non-TCP conn (net.Pipe) must not unwrap to *net.TCPConn.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	pcPipe := NewPeekConn(p1)
	if tcp, ok := pcPipe.UnwrapTCP(); ok || tcp != nil {
		t.Fatalf("expected UnwrapTCP false for net.Pipe, got (%v, %v)", tcp, ok)
	}
}

func TestSpliceRelayChunkedMultiMiBAndFallback(t *testing.T) {
	// 1) Real TCP sockets with > 1 MiB payload and pre-peeked bytes.
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen 1: %v", err)
	}
	defer ln1.Close()

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen 2: %v", err)
	}
	defer ln2.Close()

	srcSrvCh := make(chan net.Conn, 1)
	go func() { c, _ := ln1.Accept(); srcSrvCh <- c }()
	dstSrvCh := make(chan net.Conn, 1)
	go func() { c, _ := ln2.Accept(); dstSrvCh <- c }()

	srcClient, err := net.Dial("tcp", ln1.Addr().String())
	if err != nil {
		t.Fatalf("Dial 1: %v", err)
	}
	defer srcClient.Close()

	dstClient, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	defer dstClient.Close()

	srcSrv := <-srcSrvCh
	defer srcSrv.Close()
	dstSrv := <-dstSrvCh
	defer dstSrv.Close()

	const totalSize = 2*1024*1024 + 12345
	payload := bytes.Repeat([]byte("A"), totalSize)

	go func() {
		_, _ = srcClient.Write(payload)
		if cw, ok := srcClient.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	pc := NewPeekConn(srcSrv)
	if _, err := pc.Peek(16); err != nil {
		t.Fatalf("Peek: %v", err)
	}

	var counter atomic.Int64
	readDone := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(dstClient)
		readDone <- b
	}()

	n, err := SpliceRelayChunked(context.Background(), dstSrv, pc, 5*time.Second, &counter)
	if err != nil {
		t.Fatalf("SpliceRelayChunked TCP: %v", err)
	}
	if n != totalSize || counter.Load() != totalSize {
		t.Fatalf("copied = %d (counter=%d), want %d", n, counter.Load(), totalSize)
	}

	got := <-readDone
	if !bytes.Equal(got, payload) {
		t.Fatalf("received payload mismatch: len=%d, want=%d", len(got), len(payload))
	}

	// 2) Fallback path using net.Pipe (non-TCPConn).
	pSrcR, pSrcW := net.Pipe()
	pDstR, pDstW := net.Pipe()
	defer pSrcR.Close()
	defer pDstR.Close()

	go func() {
		_, _ = pSrcW.Write([]byte("pipe-fallback-data"))
		_ = pSrcW.Close()
	}()
	pipeRead := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(pDstR)
		pipeRead <- string(b)
	}()

	var pipeCounter atomic.Int64
	pn, err := SpliceRelayChunked(context.Background(), pDstW, pSrcR, 2*time.Second, &pipeCounter)
	_ = pDstW.Close()
	if err != nil {
		t.Fatalf("SpliceRelayChunked pipe: %v", err)
	}
	if pn != int64(len("pipe-fallback-data")) || pipeCounter.Load() != pn {
		t.Fatalf("pipe copied = %d (counter=%d)", pn, pipeCounter.Load())
	}
	if gotPipe := <-pipeRead; gotPipe != "pipe-fallback-data" {
		t.Fatalf("pipe data = %q, want %q", gotPipe, "pipe-fallback-data")
	}
}

func TestMixedAllowLegacyProtocolsFalseRejectsSOCKS4AndH2C(t *testing.T) {
	b := &mockBackend{
		onHTTP: func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "http1-ok")
		},
	}

	m, err := NewMixedFromSpec(Spec{
		Backend:              b,
		AllowLegacyProtocols: false,
	})
	if err != nil {
		t.Fatalf("NewMixedFromSpec: %v", err)
	}
	if m.AllowLegacyProtocols {
		t.Fatal("expected AllowLegacyProtocols=false")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = m.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = m.Shutdown(ctx)
	}()

	addr := ln.Addr().String()

	// 1) SOCKS4 must be rejected.
	c4, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial SOCKS4: %v", err)
	}
	_, _ = c4.Write([]byte{0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0x00})
	var rep4 [8]byte
	_, err = io.ReadFull(c4, rep4[:])
	_ = c4.Close()
	if err == nil && rep4[1] != socks4RepRejected {
		t.Fatalf("expected SOCKS4 rejection 0x5b, got 0x%02x", rep4[1])
	}

	// 2) H2C preface must be rejected.
	cH2C, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial H2C: %v", err)
	}
	_, _ = cH2C.Write(h2Preface)
	_ = cH2C.SetReadDeadline(time.Now().Add(time.Second))
	var tmp [1]byte
	if _, err := cH2C.Read(tmp[:]); err == nil {
		t.Fatalf("expected H2C connection to be closed when AllowLegacyProtocols=false")
	}
	_ = cH2C.Close()

	// 3) HTTP/1.1 must still work.
	resp, err := http.Get("http://" + addr + "/ok")
	if err != nil {
		t.Fatalf("HTTP/1.1 GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "http1-ok" {
		t.Fatalf("HTTP/1.1 body = %q, want %q", body, "http1-ok")
	}

	// 4) Verify Go 1.27 HTTP server protections on Mixed.
	srv := m.newHTTPServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout != 5*time.Second || srv.MaxHeaderBytes != 32<<10 || srv.MaxHeaderValueCount != 128 || srv.IdleTimeout == 0 {
		t.Fatalf("unexpected Mixed HTTP server limits: %+v", srv)
	}
}

func TestMixedSOCKS5OverTLS(t *testing.T) {
	echoAddr := startEchoTCPServer(t)
	host, portStr, _ := net.SplitHostPort(echoAddr)
	portInt, _ := net.LookupPort("tcp", portStr)

	_, _, certPEM, keyPEM := generateTestCAAndCert(t, "mixed-socks5-tls", nil, nil, nil, false)

	var gotSubj atomic.Value
	b := &mockBackend{
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			gotSubj.Store(subj)
			return net.Dial(network, addr)
		},
	}

	m, err := NewMixedFromSpec(Spec{
		Backend:              b,
		AllowLegacyProtocols: true, // must be forced false because TLS.Enabled is true
		TLS: &TLSSpec{
			Enabled: true,
			CertPEM: string(certPEM),
			KeyPEM:  string(keyPEM),
		},
		Auth: &AuthSpec{
			Required: true,
			Users: []UserSpec{
				{ID: "tls-user", Username: "alice", Password: "secret", Role: "admin"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewMixedFromSpec: %v", err)
	}
	if m.AllowLegacyProtocols {
		t.Fatal("expected AllowLegacyProtocols=false when TLS.Enabled=true")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = m.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = m.Shutdown(ctx)
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()

	// SOCKS5 greeting: version 5, 1 method (user/pass 0x02).
	_, _ = conn.Write([]byte{0x05, 0x01, 0x02})
	var methodRep [2]byte
	if _, err := io.ReadFull(conn, methodRep[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}
	if methodRep[1] != 0x02 {
		t.Fatalf("chosen auth method = 0x%02x, want 0x02", methodRep[1])
	}

	// RFC 1929 user/pass auth.
	authReq := []byte{0x01, byte(len("alice"))}
	authReq = append(authReq, "alice"...)
	authReq = append(authReq, byte(len("secret")))
	authReq = append(authReq, "secret"...)
	_, _ = conn.Write(authReq)
	var authRep [2]byte
	if _, err := io.ReadFull(conn, authRep[:]); err != nil {
		t.Fatalf("read auth rep: %v", err)
	}
	if authRep[1] != 0x00 {
		t.Fatalf("auth status = 0x%02x, want 0x00", authRep[1])
	}

	// SOCKS5 CONNECT to IPv4 echoAddr.
	ip4 := net.ParseIP(host).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(portInt >> 8), byte(portInt)}
	_, _ = conn.Write(req)
	var connRep [10]byte
	if _, err := io.ReadFull(conn, connRep[:]); err != nil {
		t.Fatalf("read connect rep: %v", err)
	}
	if connRep[1] != 0x00 {
		t.Fatalf("connect reply = 0x%02x, want 0x00", connRep[1])
	}

	_, _ = io.WriteString(conn, "socks5-tls-echo")
	buf := make([]byte, len("socks5-tls-echo"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "socks5-tls-echo" {
		t.Fatalf("echo = %q, want %q", buf, "socks5-tls-echo")
	}

	subj, ok := gotSubj.Load().(pipeline.Subject)
	if !ok || subj.ID != "tls-user" {
		t.Fatalf("unexpected SOCKS5 subject: %+v", subj)
	}
}

func TestHTTPSProxyVerCellBreakAIARejectionAndMTLSSubject(t *testing.T) {
	caCert, caKey, caPEM, _ := generateTestCAAndCert(t, "test-ca", nil, nil, nil, true)
	_, _, srvCertPEM, srvKeyPEM := generateTestCAAndCert(t, "127.0.0.1", nil, nil, nil, false)

	var lastSubj atomic.Value
	b := &mockBackend{
		onHTTP: func(w http.ResponseWriter, r *http.Request) {
			if subj, ok := SubjectFromContext(r.Context()); ok {
				lastSubj.Store(subj)
			}
			_, _ = io.WriteString(w, "mtls-ok")
		},
	}

	proxy, err := NewHTTPSProxy(HTTPSProxyConfig{
		Backend: b,
		TLS: &TLSSpec{
			Enabled:           true,
			CertPEM:           string(srvCertPEM),
			KeyPEM:            string(srvKeyPEM),
			ClientCAPEM:       string(caPEM),
			RequireClientCert: true,
		},
	})
	if err != nil {
		t.Fatalf("NewHTTPSProxy: %v", err)
	}

	// Verify HTTP server hardening defaults.
	if proxy.httpServer.ReadHeaderTimeout != 5*time.Second ||
		proxy.httpServer.MaxHeaderBytes != 32<<10 ||
		proxy.httpServer.MaxHeaderValueCount != 128 ||
		proxy.httpServer.IdleTimeout == 0 {
		t.Fatalf("unexpected HTTPSProxy httpServer limits: %+v", proxy.httpServer)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = proxy.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = proxy.Shutdown(ctx)
	}()

	// 1) Valid mTLS client cert without AIA/OCSP/CRL -> succeeds and populates Subject SAN/CN + SHA256.
	validCert, validKey := signClientCert(t, caCert, caKey, "tenant-a", []string{"client.tenant-a.local"}, nil, nil, nil)
	sum := sha256.Sum256(validCert.Certificate[0])
	wantFP := hex.EncodeToString(sum[:])

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				Certificates:       []tls.Certificate{{Certificate: validCert.Certificate, PrivateKey: validKey}},
			},
			Proxy: func(*http.Request) (*url.URL, error) {
				return url.Parse("https://" + ln.Addr().String())
			},
		},
	}
	resp, err := client.Get("http://example.com/test")
	if err != nil {
		t.Fatalf("valid mTLS request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "mtls-ok" {
		t.Fatalf("body = %q, want %q", body, "mtls-ok")
	}
	subj, ok := lastSubj.Load().(pipeline.Subject)
	if !ok || subj.ID != "tenant-a" || subj.AuthMethod != "mtls" || subj.Tags["sha256"] != wantFP || subj.Tags["san_dns"] != "client.tenant-a.local" {
		t.Fatalf("unexpected mTLS subject: %+v", subj)
	}

	// 2) VerCellBreak: client certs with external AIA / OCSP / CRL URLs must be rejected.
	cases := []struct {
		name string
		aia  []string
		ocsp []string
		crl  []string
	}{
		{name: "AIA_IssuingCertificateURL", aia: []string{"http://169.254.169.254/ca.crt"}},
		{name: "OCSPServer", ocsp: []string{"http://evil.example/ocsp"}},
		{name: "CRLDistributionPoints", crl: []string{"http://evil.example/crl.pem"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			badCert, badKey := signClientCert(t, caCert, caKey, "evil-tenant", nil, tc.aia, tc.ocsp, tc.crl)
			badClient := &http.Client{
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{
						InsecureSkipVerify: true,
						Certificates:       []tls.Certificate{{Certificate: badCert.Certificate, PrivateKey: badKey}},
					},
				},
			}
			_, err := badClient.Get("https://" + ln.Addr().String() + "/probe")
			if err == nil {
				t.Fatalf("expected TLS rejection for client cert with %s", tc.name)
			}

			// Also verify authenticateRequest rejects it directly.
			parsed, _ := x509.ParseCertificate(badCert.Certificate[0])
			req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			req.TLS = &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{parsed},
				VerifiedChains:   [][]*x509.Certificate{{parsed, caCert}},
			}
			if _, ok := proxy.authenticateRequest(req); ok {
				t.Fatalf("expected authenticateRequest to reject cert with %s", tc.name)
			}
		})
	}
}

func TestTunnelRegistryDrainAndRevoke(t *testing.T) {
	reg := NewTunnelRegistry()

	var reasons1, reasons2, reasons3 atomic.Value
	unreg1 := reg.Register("tenant-a", "api.example.com:443", func(r string) { reasons1.Store(r) })
	unreg2 := reg.Register("tenant-a", "other.example.com:443", func(r string) { reasons2.Store(r) })
	unreg3 := reg.Register("tenant-b", "api.example.com:443", func(r string) { reasons3.Store(r) })

	if reg.ActiveCount() != 3 {
		t.Fatalf("ActiveCount = %d, want 3", reg.ActiveCount())
	}

	// Revoke tenant-a + api.example.com only.
	revoked := reg.RevokeTenant("tenant-a", "api.example.com")
	if revoked != 1 {
		t.Fatalf("RevokeTenant = %d, want 1", revoked)
	}
	if r, _ := reasons1.Load().(string); r != "tenant_revoked" {
		t.Fatalf("tunnel 1 close reason = %q, want tenant_revoked", r)
	}
	if reasons2.Load() != nil || reasons3.Load() != nil {
		t.Fatalf("unexpected close on non-matching tunnels")
	}
	unreg1()

	// Graceful Drain: unreg2 finishes before deadline, unreg3 stays open until deadline -> force closed with server_drain.
	go func() {
		time.Sleep(25 * time.Millisecond)
		unreg2()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	err := reg.Drain(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Drain err = %v, want DeadlineExceeded", err)
	}
	if r, _ := reasons3.Load().(string); r != "server_drain" {
		t.Fatalf("tunnel 3 close reason = %q, want server_drain", r)
	}
	unreg3()

	// Register on closed registry immediately calls closeFn with server_drain.
	var lateReason string
	reg.Register("tenant-c", "late.example.com", func(r string) { lateReason = r })()
	if lateReason != "server_drain" {
		t.Fatalf("late register reason = %q, want server_drain", lateReason)
	}
}

func generateTestCAAndCert(t *testing.T, cn string, aia, ocsp, crl []string, isCA bool) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{cn},
		IssuingCertificateURL: aia,
		OCSPServer:            ocsp,
		CRLDistributionPoints: crl,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return cert, key, certPEM, keyPEM
}

func signClientCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, dnsNames, aia, ocsp, crl []string) (tls.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:              dnsNames,
		IssuingCertificateURL: aia,
		OCSPServer:            ocsp,
		CRLDistributionPoints: crl,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, key
}
