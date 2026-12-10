package inbound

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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/router"
	"github.com/baibeicha/trectacore/ssrf"
)

type testPKI struct {
	caCert     *x509.Certificate
	caPEM      string
	caPool     *x509.CertPool
	serverCert tls.Certificate
	serverPEM  string
	serverKey  string
	clientCert tls.Certificate
}

func generateTestPKI(t *testing.T, clientCN string) testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "trecta-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	signLeaf := func(serial int64, cn string, eku []x509.ExtKeyUsage, ips []net.IP, dns []string) (tls.Certificate, string, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  eku,
			IPAddresses:  ips,
			DNSNames:     dns,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatalf("marshal leaf key: %v", err)
		}
		certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
		pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			t.Fatalf("X509KeyPair: %v", err)
		}
		return pair, certPEM, keyPEM
	}

	srvCert, srvPEM, srvKey := signLeaf(
		2,
		"proxy.test.local",
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		[]net.IP{net.ParseIP("127.0.0.1")},
		[]string{"localhost", "proxy.test.local"},
	)
	cliCert, _, _ := signLeaf(
		3,
		clientCN,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		nil,
		nil,
	)

	return testPKI{
		caCert:     caCert,
		caPEM:      caPEM,
		caPool:     pool,
		serverCert: srvCert,
		serverPEM:  srvPEM,
		serverKey:  srvKey,
		clientCert: cliCert,
	}
}

func startTestHTTPSProxy(t *testing.T, cfg HTTPSProxyConfig) (*HTTPSProxy, string, <-chan error) {
	t.Helper()
	p, err := NewHTTPSProxy(cfg)
	if err != nil {
		t.Fatalf("NewHTTPSProxy: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- p.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := p.Shutdown(ctx); err != nil {
			t.Errorf("HTTPSProxy.Shutdown returned error: %v", err)
		}
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("HTTPSProxy.Serve returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("HTTPSProxy.Serve did not exit on Shutdown")
		}
	})
	return p, ln.Addr().String(), errCh
}

func newHTTP1ConnectBackend(t *testing.T, echoAddr string, onSubj func(pipeline.Subject)) *mockBackend {
	t.Helper()
	return &mockBackend{
		onHTTP: func(w http.ResponseWriter, r *http.Request) {
			subj, ok := SubjectFromContext(r.Context())
			if !ok {
				http.Error(w, "missing subject", http.StatusInternalServerError)
				return
			}
			if onSubj != nil {
				onSubj(subj)
			}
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
			_, _ = io.WriteString(w, "forwarded:"+subj.ID+":"+r.URL.String())
		},
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			if onSubj != nil {
				onSubj(subj)
			}
			return net.Dial(network, addr)
		},
	}
}

func assertNoProxyLeak(t *testing.T, resp *http.Response) {
	t.Helper()
	if resp.StatusCode == http.StatusProxyAuthRequired {
		t.Fatalf("anti-probing violation: returned 407 Proxy Authentication Required")
	}
	if v := resp.Header.Get("Proxy-Authenticate"); v != "" {
		t.Fatalf("anti-probing violation: Proxy-Authenticate header %q must not be set", v)
	}
}

func TestRegistryBuildsHTTPSProxy(t *testing.T) {
	pki := generateTestPKI(t, "alice")
	reg := NewRegistry()
	for _, typ := range []string{"https-proxy", "https", "HTTPS-PROXY"} {
		if !reg.Has(typ) {
			t.Fatalf("expected registry to have %q", typ)
		}
		srv, err := reg.Build(Spec{
			Type:    typ,
			Backend: &mockBackend{},
			TLS: &TLSSpec{
				Enabled: true,
				CertPEM: pki.serverPEM,
				KeyPEM:  pki.serverKey,
			},
		})
		if err != nil {
			t.Fatalf("reg.Build(%q): %v", typ, err)
		}
		if _, ok := srv.(*HTTPSProxy); !ok {
			t.Fatalf("reg.Build(%q) returned %T, want *HTTPSProxy", typ, srv)
		}
	}
}

func TestNewHTTPSProxyTLSValidationAndACME(t *testing.T) {
	pki := generateTestPKI(t, "alice")

	t.Run("RequiresCertOrACME", func(t *testing.T) {
		_, err := NewHTTPSProxy(HTTPSProxyConfig{
			Backend: &mockBackend{},
		})
		if err == nil {
			t.Fatal("expected error when neither TLS cert nor ACME is configured")
		}
	})

	t.Run("RequiresBackend", func(t *testing.T) {
		_, err := NewHTTPSProxy(HTTPSProxyConfig{
			TLS: &TLSSpec{CertPEM: pki.serverPEM, KeyPEM: pki.serverKey},
		})
		if !errors.Is(err, ErrNilBackend) {
			t.Fatalf("got err=%v, want ErrNilBackend", err)
		}
	})

	t.Run("RejectsMismatchedPEMAndPath", func(t *testing.T) {
		if _, err := NewHTTPSProxy(HTTPSProxyConfig{
			Backend: &mockBackend{},
			TLS:     &TLSSpec{CertPEM: pki.serverPEM},
		}); err == nil {
			t.Fatal("expected error for CertPEM without KeyPEM")
		}
		if _, err := NewHTTPSProxy(HTTPSProxyConfig{
			Backend: &mockBackend{},
			TLS:     &TLSSpec{CertPath: "/tmp/cert.pem"},
		}); err == nil {
			t.Fatal("expected error for CertPath without KeyPath")
		}
	})

	t.Run("LoadsCertPathFromFiles", func(t *testing.T) {
		dir := t.TempDir()
		certFile := filepath.Join(dir, "server.crt")
		keyFile := filepath.Join(dir, "server.key")
		if err := os.WriteFile(certFile, []byte(pki.serverPEM), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyFile, []byte(pki.serverKey), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := NewHTTPSProxy(HTTPSProxyConfig{
			Backend: &mockBackend{},
			TLS:     &TLSSpec{CertPath: certFile, KeyPath: keyFile, MinVersion: "1.3"},
		})
		if err != nil {
			t.Fatalf("NewHTTPSProxy from files: %v", err)
		}
		if p.TLSConfig().MinVersion != tls.VersionTLS13 {
			t.Fatalf("MinVersion = %d, want TLS 1.3", p.TLSConfig().MinVersion)
		}
	})

	t.Run("ACMEAutocertConfiguration", func(t *testing.T) {
		cacheDir := filepath.Join(t.TempDir(), "acme-cache")
		p, err := NewHTTPSProxy(HTTPSProxyConfig{
			Backend: &mockBackend{},
			TLS: &TLSSpec{
				ACME: &ACMESpec{
					Enabled:      true,
					Domains:      []string{"proxy.example.com"},
					Email:        "ops@example.com",
					CacheDir:     cacheDir,
					DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
					Challenge:    "tls-alpn-01",
				},
			},
		})
		if err != nil {
			t.Fatalf("NewHTTPSProxy with ACME: %v", err)
		}
		tc := p.TLSConfig()
		if tc.GetCertificate == nil {
			t.Fatal("expected TLSConfig.GetCertificate to be configured for ACME")
		}
		hasALPN := false
		for _, proto := range tc.NextProtos {
			if proto == "acme-tls/1" {
				hasALPN = true
				break
			}
		}
		if !hasALPN {
			t.Fatalf("NextProtos = %v, expected acme-tls/1", tc.NextProtos)
		}
		if p.acmeMgr == nil || p.acmeMgr.Client == nil || p.acmeMgr.Client.DirectoryURL != "https://acme-staging-v02.api.letsencrypt.org/directory" {
			t.Fatalf("unexpected autocert manager configuration: %+v", p.acmeMgr)
		}
		// HTTP-01 challenge handler passes non-ACME paths through to fallback.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://proxy.example.com/healthz", nil)
		p.HTTPChallengeHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "fallback-ok")
		})).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "fallback-ok" {
			t.Fatalf("HTTPChallengeHandler fallback = %d %q", rec.Code, rec.Body.String())
		}
	})
}

func TestHTTPSProxyHTTP1ConnectBasicAndBearer(t *testing.T) {
	pki := generateTestPKI(t, "alice")
	echoAddr := startEchoTCPServer(t)

	var lastSubj atomic.Value
	b := newHTTP1ConnectBackend(t, echoAddr, func(s pipeline.Subject) {
		lastSubj.Store(s)
	})

	_, addr, _ := startTestHTTPSProxy(t, HTTPSProxyConfig{
		Backend: b,
		TLS: &TLSSpec{
			Enabled: true,
			CertPEM: pki.serverPEM,
			KeyPEM:  pki.serverKey,
		},
		Auth: &AuthSpec{
			Required: true,
			Mode:     "any",
			Users: []UserSpec{
				{ID: "alice", Username: "alice", Password: "secret"},
				{ID: "svc-bearer", Token: "tok-123"},
			},
		},
	})

	dialHTTPS := func(authHeader string) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			RootCAs:    pki.caPool,
			ServerName: "proxy.test.local",
			NextProtos: []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls dial: %v", err)
		}
		defer conn.Close()

		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", echoAddr, echoAddr, authHeader)
		if _, err := io.WriteString(conn, req); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}

		payload := []byte("http1-tls-tunnel-ok")
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write tunnel: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(br, got); err != nil {
			t.Fatalf("read tunnel: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("echo = %q, want %q", got, payload)
		}
	}

	t.Run("Basic", func(t *testing.T) {
		dialHTTPS(basicAuthHeader("alice", "secret"))
		subj, _ := lastSubj.Load().(pipeline.Subject)
		if subj.ID != "alice" || subj.AuthMethod != "basic" {
			t.Fatalf("subj = %+v, want ID=alice AuthMethod=basic", subj)
		}
	})

	t.Run("Bearer", func(t *testing.T) {
		dialHTTPS("Bearer tok-123")
		subj, _ := lastSubj.Load().(pipeline.Subject)
		if subj.ID != "svc-bearer" || subj.AuthMethod != "bearer" {
			t.Fatalf("subj = %+v, want ID=svc-bearer AuthMethod=bearer", subj)
		}
	})

	t.Run("HTTPForwardOverTLS", func(t *testing.T) {
		proxyURL, _ := url.Parse("https://" + addr)
		client := &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyURL(proxyURL),
				TLSClientConfig: &tls.Config{
					RootCAs:    pki.caPool,
					ServerName: "proxy.test.local",
				},
			},
		}
		req, err := http.NewRequest(http.MethodGet, "http://example.com/resource", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Proxy-Authorization", "Bearer tok-123")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("client.Do: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "forwarded:svc-bearer:") {
			t.Fatalf("unexpected forward response: %d %q", resp.StatusCode, body)
		}
	})
}

func TestHTTPSProxyHTTP2ConnectTunnelAndErrors(t *testing.T) {
	pki := generateTestPKI(t, "alice")
	echoAddr := startEchoTCPServer(t)

	var (
		mu       sync.Mutex
		dials    []dialRecord
		protoMaj atomic.Int32
	)

	b := &mockBackend{
		onHTTP: func(w http.ResponseWriter, r *http.Request) {
			protoMaj.Store(int32(r.ProtoMajor))
			w.WriteHeader(http.StatusOK)
		},
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			mu.Lock()
			dials = append(dials, dialRecord{subj: subj, network: network, addr: addr})
			mu.Unlock()

			switch addr {
			case "blocked-ssrf.local:443":
				return nil, fmt.Errorf("%w: private ip", ssrf.ErrBlocked)
			case "blocked-policy.local:443":
				return nil, fmt.Errorf("%w: denied", router.ErrPolicyDenied)
			case "dial-fail.local:443":
				return nil, errors.New("connection refused")
			}
			return net.Dial(network, addr)
		},
	}

	_, addr, _ := startTestHTTPSProxy(t, HTTPSProxyConfig{
		Backend: b,
		TLS: &TLSSpec{
			Enabled: true,
			CertPEM: pki.serverPEM,
			KeyPEM:  pki.serverKey,
		},
		Auth: &AuthSpec{
			Required: true,
			Users: []UserSpec{
				{ID: "h2-user", Username: "h2-user", Password: "pw", Tags: map[string]string{"tier": "pro"}},
			},
		},
	})

	h2Client := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				RootCAs:    pki.caPool,
				ServerName: "proxy.test.local",
				NextProtos: []string{"h2", "http/1.1"},
			},
		},
	}

	t.Run("BidirectionalTunnel", func(t *testing.T) {
		pr, pw := io.Pipe()
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: addr},
			Host:   echoAddr,
			Header: http.Header{
				"Proxy-Authorization": []string{basicAuthHeader("h2-user", "pw")},
			},
			Body: pr,
		}
		resp, err := h2Client.Do(req)
		if err != nil {
			t.Fatalf("h2 CONNECT: %v", err)
		}
		defer resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("ProtoMajor = %d, want 2", resp.ProtoMajor)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		msg1 := []byte("hello-h2-connect-1|")
		if _, err := pw.Write(msg1); err != nil {
			t.Fatalf("write pipe 1: %v", err)
		}
		got1 := make([]byte, len(msg1))
		if _, err := io.ReadFull(resp.Body, got1); err != nil {
			t.Fatalf("read h2 body 1: %v", err)
		}
		if !bytes.Equal(got1, msg1) {
			t.Fatalf("got1 = %q, want %q", got1, msg1)
		}

		msg2 := []byte("hello-h2-connect-2")
		if _, err := pw.Write(msg2); err != nil {
			t.Fatalf("write pipe 2: %v", err)
		}
		_ = pw.Close()

		rest, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ReadAll rest: %v", err)
		}
		if !bytes.Equal(rest, msg2) {
			t.Fatalf("rest = %q, want %q", rest, msg2)
		}

		mu.Lock()
		last := dials[len(dials)-1]
		mu.Unlock()
		if last.subj.ID != "h2-user" || last.subj.Tags["tier"] != "pro" {
			t.Fatalf("unexpected DialTarget subject: %+v", last.subj)
		}
		if last.addr != echoAddr {
			t.Fatalf("dial addr = %q, want %q", last.addr, echoAddr)
		}
	})

	t.Run("ServerClosesFirstWithoutClientEOF", func(t *testing.T) {
		bannerLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer bannerLn.Close()
		go func() {
			c, err := bannerLn.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "SMTP-220-ready")
			_ = c.Close()
		}()

		pr, pw := io.Pipe()
		defer pw.Close()
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: addr},
			Host:   bannerLn.Addr().String(),
			Header: http.Header{
				"Proxy-Authorization": []string{"Bearer " + ""},
			},
			Body: pr,
		}
		req.Header.Set("Proxy-Authorization", basicAuthHeader("h2-user", "pw"))
		resp, err := h2Client.Do(req)
		if err != nil {
			t.Fatalf("h2 CONNECT: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(got) != "SMTP-220-ready" {
			t.Fatalf("got = %q, want SMTP-220-ready", got)
		}
	})

	t.Run("ErrorStatusMappingAndDefaultPort", func(t *testing.T) {
		cases := []struct {
			host       string
			wantStatus int
		}{
			{host: "blocked-ssrf.local", wantStatus: http.StatusForbidden},
			{host: "blocked-policy.local:443", wantStatus: http.StatusForbidden},
			{host: "dial-fail.local", wantStatus: http.StatusBadGateway},
		}
		for _, tc := range cases {
			req := &http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Scheme: "https", Host: addr},
				Host:   tc.host,
				Header: http.Header{
					"Proxy-Authorization": []string{basicAuthHeader("h2-user", "pw")},
				},
			}
			resp, err := h2Client.Do(req)
			if err != nil {
				t.Fatalf("CONNECT %s: %v", tc.host, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("CONNECT %s status = %d, want %d", tc.host, resp.StatusCode, tc.wantStatus)
			}
		}
	})
}

func TestHTTPSProxyMTLSClientCertAuth(t *testing.T) {
	pki := generateTestPKI(t, "mtls-service-a")
	echoAddr := startEchoTCPServer(t)

	var lastSubj atomic.Value
	b := newHTTP1ConnectBackend(t, echoAddr, func(s pipeline.Subject) {
		lastSubj.Store(s)
	})

	t.Run("RequireClientCert", func(t *testing.T) {
		_, addr, _ := startTestHTTPSProxy(t, HTTPSProxyConfig{
			Backend: b,
			TLS: &TLSSpec{
				Enabled:           true,
				CertPEM:           pki.serverPEM,
				KeyPEM:            pki.serverKey,
				ClientCAPEM:       pki.caPEM,
				RequireClientCert: true,
			},
		})

		h2Client := &http.Client{
			Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{
					RootCAs:      pki.caPool,
					ServerName:   "proxy.test.local",
					Certificates: []tls.Certificate{pki.clientCert},
				},
			},
		}
		pr, pw := io.Pipe()
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: addr},
			Host:   echoAddr,
			Body:   pr,
		}
		resp, err := h2Client.Do(req)
		if err != nil {
			t.Fatalf("mTLS h2 CONNECT: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		_, _ = pw.Write([]byte("mtls-ok"))
		_ = pw.Close()
		got, err := io.ReadAll(resp.Body)
		if err != nil || string(got) != "mtls-ok" {
			t.Fatalf("tunnel body = %q err=%v, want %q", got, err, "mtls-ok")
		}
		subj, _ := lastSubj.Load().(pipeline.Subject)
		if subj.ID != "mtls-service-a" || subj.AuthMethod != "mtls" {
			t.Fatalf("mTLS subject = %+v, want ID=mtls-service-a AuthMethod=mtls", subj)
		}
	})

	t.Run("VerifyClientCertIfGiven_MasqueradesWithoutCert", func(t *testing.T) {
		_, addr, _ := startTestHTTPSProxy(t, HTTPSProxyConfig{
			Backend: b,
			TLS: &TLSSpec{
				Enabled:     true,
				CertPEM:     pki.serverPEM,
				KeyPEM:      pki.serverKey,
				ClientCAPEM: pki.caPEM,
			},
		})

		noCertClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    pki.caPool,
					ServerName: "proxy.test.local",
				},
			},
		}
		resp, err := noCertClient.Get("https://" + addr + "/")
		if err != nil {
			t.Fatalf("GET without client cert: %v", err)
		}
		defer resp.Body.Close()
		assertNoProxyLeak(t, resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200 masquerade", resp.StatusCode)
		}
	})
}

func TestHTTPSProxyTransportSecretAuth(t *testing.T) {
	pki := generateTestPKI(t, "alice")
	echoAddr := startEchoTCPServer(t)

	var lastSubj atomic.Value
	b := newHTTP1ConnectBackend(t, echoAddr, func(s pipeline.Subject) {
		lastSubj.Store(s)
	})

	_, addr, _ := startTestHTTPSProxy(t, HTTPSProxyConfig{
		Backend: b,
		TLS: &TLSSpec{
			Enabled: true,
			CertPEM: pki.serverPEM,
			KeyPEM:  pki.serverKey,
		},
		Transport: &TransportSpec{
			Path:    "/secret-edge",
			Headers: map[string]string{"X-Edge-Secret": "s3cr3t-token"},
		},
	})

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pki.caPool,
			ServerName: "proxy.test.local",
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}

	// Missing secret header -> masquerade fallback.
	respBad, err := client.Get("https://" + addr + "/secret-edge")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respBad.Body)
	_ = respBad.Body.Close()
	assertNoProxyLeak(t, respBad)
	if respBad.StatusCode != http.StatusOK {
		t.Fatalf("missing secret status = %d, want 200 masquerade", respBad.StatusCode)
	}

	// Matching path and header -> authenticated to backend.
	reqOK, _ := http.NewRequest(http.MethodGet, "https://"+addr+"/secret-edge", nil)
	reqOK.Header.Set("X-Edge-Secret", "s3cr3t-token")
	respOK, err := client.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	defer respOK.Body.Close()
	body, _ := io.ReadAll(respOK.Body)
	if !strings.HasPrefix(string(body), "forwarded:transport:") {
		t.Fatalf("unexpected body %q, want forwarded:transport:...", body)
	}
	subj, _ := lastSubj.Load().(pipeline.Subject)
	if subj.AuthMethod != "transport" {
		t.Fatalf("subj.AuthMethod = %q, want transport", subj.AuthMethod)
	}
}

func TestHTTPSProxyMasqueradeFallbacks(t *testing.T) {
	pki := generateTestPKI(t, "alice")

	t.Run("StaticHTMLStub_Never407", func(t *testing.T) {
		var backendCalls atomic.Int32
		b := &mockBackend{
			onHTTP: func(w http.ResponseWriter, r *http.Request) {
				backendCalls.Add(1)
				w.WriteHeader(http.StatusTeapot)
			},
			onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
				backendCalls.Add(1)
				return nil, errors.New("should not dial")
			},
		}

		_, addr, _ := startTestHTTPSProxy(t, HTTPSProxyConfig{
			Backend: b,
			TLS: &TLSSpec{
				Enabled: true,
				CertPEM: pki.serverPEM,
				KeyPEM:  pki.serverKey,
			},
			Auth: &AuthSpec{
				Required: true,
				Users:    []UserSpec{{ID: "alice", Username: "alice", Password: "secret"}},
			},
		})

		for _, forceH2 := range []bool{false, true} {
			tr := &http.Transport{
				ForceAttemptHTTP2: forceH2,
				TLSClientConfig: &tls.Config{
					RootCAs:    pki.caPool,
					ServerName: "proxy.test.local",
				},
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}

			// Unauthenticated GET /
			resp, err := client.Get("https://" + addr + "/")
			if err != nil {
				t.Fatalf("GET (h2=%v): %v", forceH2, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			assertNoProxyLeak(t, resp)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET status = %d, want 200", resp.StatusCode)
			}
			if !strings.Contains(string(body), "<h1>Welcome</h1>") {
				t.Fatalf("GET body = %q, want default Welcome HTML", body)
			}

			// Invalid Proxy-Authorization GET /login
			badReq, _ := http.NewRequest(http.MethodPost, "https://"+addr+"/login", strings.NewReader("u=1"))
			badReq.Header.Set("Proxy-Authorization", basicAuthHeader("alice", "wrong"))
			respBad, err := client.Do(badReq)
			if err != nil {
				t.Fatalf("POST invalid auth: %v", err)
			}
			_ = respBad.Body.Close()
			assertNoProxyLeak(t, respBad)
			if respBad.StatusCode != http.StatusOK {
				t.Fatalf("POST invalid auth status = %d, want 200", respBad.StatusCode)
			}

			// Unauthenticated CONNECT
			connReq := &http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Scheme: "https", Host: addr},
				Host:   "example.com:443",
			}
			respConn, err := client.Do(connReq)
			if err != nil {
				t.Fatalf("unauthenticated CONNECT (h2=%v): %v", forceH2, err)
			}
			connBody, _ := io.ReadAll(respConn.Body)
			_ = respConn.Body.Close()
			assertNoProxyLeak(t, respConn)
			if respConn.StatusCode != http.StatusOK {
				t.Fatalf("unauthenticated CONNECT status = %d, want 200", respConn.StatusCode)
			}
			if !strings.Contains(string(connBody), "<h1>Welcome</h1>") {
				t.Fatalf("unauthenticated CONNECT body = %q, want Welcome HTML", connBody)
			}
		}

		if backendCalls.Load() != 0 {
			t.Fatalf("backend should never be called on unauthenticated requests, got %d", backendCalls.Load())
		}
	})

	t.Run("ReverseProxyFallbackAddr_Never407", func(t *testing.T) {
		var sawHost string
		var sawMu sync.Mutex
		decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawMu.Lock()
			sawHost = r.Host
			sawMu.Unlock()
			w.Header().Set("X-Decoy-Server", "nginx-mock")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "decoy:"+r.Method+":"+r.URL.RequestURI())
		}))
		defer decoy.Close()

		decoyURL, _ := url.Parse(decoy.URL)
		_, addr, _ := startTestHTTPSProxy(t, HTTPSProxyConfig{
			Backend: &mockBackend{},
			TLS: &TLSSpec{
				Enabled: true,
				CertPEM: pki.serverPEM,
				KeyPEM:  pki.serverKey,
			},
			Auth: &AuthSpec{
				Required: true,
				Users:    []UserSpec{{ID: "alice", Username: "alice", Password: "secret"}},
			},
			Fallback: &FallbackSpec{
				Addr:       decoyURL.Host,
				ServerName: "www.decoy.example",
			},
		})

		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    pki.caPool,
					ServerName: "proxy.test.local",
				},
			},
		}

		resp, err := client.Get("https://" + addr + "/assets/app.js?v=1")
		if err != nil {
			t.Fatalf("GET fallback proxy: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assertNoProxyLeak(t, resp)
		if resp.StatusCode != http.StatusOK || string(body) != "decoy:GET:/assets/app.js?v=1" {
			t.Fatalf("fallback response = %d %q", resp.StatusCode, body)
		}
		if resp.Header.Get("X-Decoy-Server") != "nginx-mock" {
			t.Fatalf("missing X-Decoy-Server header")
		}
		sawMu.Lock()
		gotHost := sawHost
		sawMu.Unlock()
		if gotHost != "www.decoy.example" {
			t.Fatalf("fallback Host = %q, want www.decoy.example", gotHost)
		}

		// Unauthenticated CONNECT also returns decoy 200 OK without 407 / Proxy-Authenticate.
		connReq := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: addr},
			Host:   "internal.example:443",
		}
		respConn, err := client.Do(connReq)
		if err != nil {
			t.Fatalf("unauthenticated CONNECT to reverse proxy fallback: %v", err)
		}
		connBody, _ := io.ReadAll(respConn.Body)
		_ = respConn.Body.Close()
		assertNoProxyLeak(t, respConn)
		if respConn.StatusCode != http.StatusOK || string(connBody) != "decoy:GET:/" {
			t.Fatalf("fallback CONNECT = %d %q", respConn.StatusCode, connBody)
		}
	})

	t.Run("RootDirFileServerFallback_Never407", func(t *testing.T) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<html>static-site</html>"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, addr, _ := startTestHTTPSProxy(t, HTTPSProxyConfig{
			Backend: &mockBackend{},
			TLS: &TLSSpec{
				Enabled: true,
				CertPEM: pki.serverPEM,
				KeyPEM:  pki.serverKey,
			},
			Auth: &AuthSpec{
				Required: true,
				Users:    []UserSpec{{ID: "alice", Username: "alice", Password: "secret"}},
			},
			Fallback: &FallbackSpec{
				RootDir: root,
			},
		})

		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    pki.caPool,
					ServerName: "proxy.test.local",
				},
			},
		}
		resp, err := client.Get("https://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assertNoProxyLeak(t, resp)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "static-site") {
			t.Fatalf("RootDir GET = %d %q", resp.StatusCode, body)
		}
	})
}

func TestHTTPSProxyCleanShutdown(t *testing.T) {
	pki := generateTestPKI(t, "alice")
	p, err := NewHTTPSProxy(HTTPSProxyConfig{
		Backend: &mockBackend{},
		TLS: &TLSSpec{
			Enabled: true,
			CertPEM: pki.serverPEM,
			KeyPEM:  pki.serverKey,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- p.Serve(ln)
	}()

	// Verify server is accepting connections before shutdown.
	c, err := tls.Dial("tcp", addr, &tls.Config{
		RootCAs:    pki.caPool,
		ServerName: "proxy.test.local",
	})
	if err != nil {
		t.Fatalf("initial tls dial: %v", err)
	}
	_ = c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := p.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve returned error after Shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not exit after Shutdown")
	}

	// Second Serve after Shutdown must fail with net.ErrClosed.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	if err := p.Serve(ln2); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve after Shutdown err = %v, want net.ErrClosed", err)
	}
}
