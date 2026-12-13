package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCATenantIntermediateIsolation(t *testing.T) {
	ca, err := GenerateCA("Trecta Root CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	certA1, err := ca.CertForTenantHost("tenant-a", "api.example.com:443")
	if err != nil {
		t.Fatalf("CertForTenantHost(tenant-a): %v", err)
	}
	certA2, err := ca.CertForTenantHost("tenant-a", "api.example.com")
	if err != nil {
		t.Fatalf("CertForTenantHost(tenant-a) cached: %v", err)
	}
	if certA1 != certA2 {
		t.Fatal("expected cached leaf cert pointer for same tenant+host")
	}

	certB, err := ca.CertForTenantHost("tenant-b", "api.example.com")
	if err != nil {
		t.Fatalf("CertForTenantHost(tenant-b): %v", err)
	}
	if certA1 == certB {
		t.Fatal("expected distinct leaf certs across tenants")
	}
	if len(certA1.Certificate) < 2 || len(certB.Certificate) < 2 {
		t.Fatalf("expected leaf+intermediate chain, got lens %d and %d", len(certA1.Certificate), len(certB.Certificate))
	}
	if bytes.Equal(certA1.Certificate[1], certB.Certificate[1]) {
		t.Fatal("expected distinct intermediate CAs for tenant-a and tenant-b")
	}

	// Verify both chains against Root CA.
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("failed to append root CA PEM")
	}
	for name, tc := range map[string]*tls.Certificate{"tenant-a": certA1, "tenant-b": certB} {
		interPool := x509.NewCertPool()
		interCert, err := x509.ParseCertificate(tc.Certificate[1])
		if err != nil {
			t.Fatalf("%s parse intermediate: %v", name, err)
		}
		interPool.AddCert(interCert)
		if _, err := tc.Leaf.Verify(x509.VerifyOptions{
			DNSName:       "api.example.com",
			Roots:         rootPool,
			Intermediates: interPool,
		}); err != nil {
			t.Fatalf("%s chain verification failed: %v", name, err)
		}
	}

	// Concurrent tenant cert minting under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tenant := "tenant-race-1"
			if idx%2 == 0 {
				tenant = "tenant-race-2"
			}
			if _, err := ca.CertForTenantHost(tenant, "svc.internal"); err != nil {
				t.Errorf("concurrent CertForTenantHost(%s): %v", tenant, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestInterceptorSNIBypassRecheck(t *testing.T) {
	ca, err := GenerateCA("Trecta SNI Bypass CA", time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	ic := NewInterceptor(Config{
		CA:             ca,
		BypassSuffixes: []string{".bypass.local"},
	})

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ic.ServeConnect(w, r, nil, nil)
	}))
	defer proxy.Close()

	proxyURL, _ := url.Parse(proxy.URL)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(ca.CertPEM())

	// CONNECT target is an IP (not in bypass list), but ClientHello SNI is a bypassed domain.
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool,
				ServerName: "secret.bypass.local",
			},
		},
	}

	resp, err := client.Get("https://127.0.0.1:443/test")
	if err == nil {
		resp.Body.Close()
		t.Fatal("expected TLS handshake error when SNI matches bypass list")
	}
}

func TestInterceptorStreamingBodyHooks(t *testing.T) {
	ca, err := GenerateCA("Trecta Stream Hook CA", time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("up:" + string(body)))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)

	var reqHookCalled, respHookCalled bool
	ic := NewInterceptor(Config{
		CA: ca,
		WrapRequestBody: func(req *http.Request, body io.ReadCloser) (io.ReadCloser, error) {
			reqHookCalled = true
			// Streaming uppercase transform without buffering full body in RAM.
			return &upperReadCloser{rc: body}, nil
		},
		WrapResponseBody: func(req *http.Request, resp *http.Response, body io.ReadCloser) (io.ReadCloser, error) {
			respHookCalled = true
			resp.Header.Set("X-Stream-Inspected", "true")
			// Streaming prefix/suffix or passthrough wrapper.
			return &replaceReadCloser{rc: body, old: "up:", new: "ok:"}, nil
		},
	})

	upTransport := upstream.Client().Transport.(*http.Transport).Clone()
	upTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upURL.Host)
	}
	upTransport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Trecta-Tenant", "acme")
		ic.ServeConnect(w, r, (&net.Dialer{}).DialContext, upTransport)
	}))
	defer proxy.Close()

	proxyURL, _ := url.Parse(proxy.URL)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(ca.CertPEM())

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: caPool,
			},
		},
	}

	resp, err := client.Post("https://stream.example.test/data", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatalf("MITM POST failed: %v", err)
	}
	defer resp.Body.Close()

	got, _ := io.ReadAll(resp.Body)
	if !reqHookCalled || !respHookCalled {
		t.Fatalf("expected both streaming hooks called, req=%v resp=%v", reqHookCalled, respHookCalled)
	}
	if resp.Header.Get("X-Stream-Inspected") != "true" {
		t.Fatalf("expected X-Stream-Inspected header, got %v", resp.Header)
	}
	if string(got) != "ok:HELLO" {
		t.Fatalf("expected transformed stream 'ok:HELLO', got %q", string(got))
	}
}

type upperReadCloser struct {
	rc io.ReadCloser
}

func (u *upperReadCloser) Read(p []byte) (int, error) {
	n, err := u.rc.Read(p)
	for i := 0; i < n; i++ {
		if p[i] >= 'a' && p[i] <= 'z' {
			p[i] -= 'a' - 'A'
		}
	}
	return n, err
}

func (u *upperReadCloser) Close() error { return u.rc.Close() }

type replaceReadCloser struct {
	rc  io.ReadCloser
	old string
	new string
}

func (r *replaceReadCloser) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if n > 0 {
		s := strings.ReplaceAll(string(p[:n]), r.old, r.new)
		copy(p, s)
		n = len(s)
	}
	return n, err
}

func (r *replaceReadCloser) Close() error { return r.rc.Close() }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestInterceptorCheckRequestBlocksSpoofedHost(t *testing.T) {
	ca, err := GenerateCA("Trecta MITM Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	var upstreamCalls int
	ic := NewInterceptor(Config{
		CA: ca,
		CheckRequest: func(_ context.Context, req *http.Request) error {
			if req.URL.Hostname() == "127.0.0.1" {
				return errors.New("ssrf blocked")
			}
			return nil
		},
	})

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ic.ServeConnect(w, r, nil, roundTripFunc(func(req *http.Request) (*http.Response, error) {
			upstreamCalls++
			return &http.Response{
				StatusCode: http.StatusOK,
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}))
	}))
	defer proxySrv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(proxySrv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	connectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	connectResp.Body.Close()
	if connectResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", connectResp.StatusCode)
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         "allowed.example",
		InsecureSkipVerify: true,
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("tls handshake: %v", err)
	}
	defer tlsConn.Close()

	if _, err := io.WriteString(tlsConn, "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"); err != nil {
		t.Fatalf("write inner request: %v", err)
	}
	innerResp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read inner response: %v", err)
	}
	innerResp.Body.Close()
	if innerResp.StatusCode != http.StatusForbidden {
		t.Fatalf("inner response status = %d, want 403", innerResp.StatusCode)
	}
	if upstreamCalls != 0 {
		t.Fatalf("expected 0 upstream RoundTrip calls, got %d", upstreamCalls)
	}
}
