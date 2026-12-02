package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCAGenerateSaveLoadAndLeafCache(t *testing.T) {
	ca, err := GenerateCA("Trecta Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA failed: %v", err)
	}
	if len(ca.CertPEM()) == 0 {
		t.Fatal("expected non-empty CertPEM")
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if err := ca.SaveCA(certPath, keyPath); err != nil {
		t.Fatalf("SaveCA failed: %v", err)
	}

	loaded, err := LoadCA(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadCA failed: %v", err)
	}
	if !bytes.Equal(ca.CertPEM(), loaded.CertPEM()) {
		t.Fatal("loaded CA CertPEM does not match saved")
	}

	// Verify leaf cert for DNS host and cache hit.
	c1, err := loaded.CertForHost("Example.COM:443")
	if err != nil {
		t.Fatalf("CertForHost DNS failed: %v", err)
	}
	c2, err := loaded.CertForHost("example.com")
	if err != nil {
		t.Fatalf("CertForHost DNS cached failed: %v", err)
	}
	if c1 != c2 {
		t.Fatal("expected cached *tls.Certificate pointer to match")
	}
	if len(c1.Leaf.DNSNames) != 1 || c1.Leaf.DNSNames[0] != "example.com" {
		t.Fatalf("unexpected DNSNames: %+v", c1.Leaf.DNSNames)
	}

	// Verify leaf cert for IP address.
	ipCert, err := loaded.CertForHost("127.0.0.1:8443")
	if err != nil {
		t.Fatalf("CertForHost IP failed: %v", err)
	}
	if len(ipCert.Leaf.IPAddresses) != 1 || ipCert.Leaf.IPAddresses[0].String() != "127.0.0.1" {
		t.Fatalf("unexpected IPAddresses: %+v", ipCert.Leaf.IPAddresses)
	}

	// Verify concurrent singleflight & cache safety under -race.
	var wg sync.WaitGroup
	certs := make([]*tls.Certificate, 16)
	for i := range certs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := loaded.CertForHost("concurrent.internal")
			if err != nil {
				t.Errorf("concurrent CertForHost failed: %v", err)
				return
			}
			certs[idx] = c
		}(i)
	}
	wg.Wait()
	for i := 1; i < len(certs); i++ {
		if certs[i] != certs[0] {
			t.Fatalf("expected singleflight to return identical cert pointer at %d", i)
		}
	}
}

func TestInterceptorBypassTunneling(t *testing.T) {
	ca, err := GenerateCA("Trecta Bypass CA", time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("bypassed-ok"))
	}))
	defer upstream.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}

	var exchangeCount int
	var mu sync.Mutex
	ic := NewInterceptor(Config{
		CA:             ca,
		BypassSuffixes: []string{".bypass.local"},
		OnExchange: func(ex Exchange) {
			mu.Lock()
			exchangeCount++
			mu.Unlock()
		},
	})

	if !ic.ShouldBypass("api.bypass.local:443") {
		t.Fatal("expected api.bypass.local:443 to be bypassed")
	}
	if ic.ShouldBypass("api.intercept.local:443") {
		t.Fatal("expected api.intercept.local:443 NOT to be bypassed")
	}

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		ic.ServeConnect(w, r, func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upURL.Host)
		}, upstream.Client().Transport)
	}))
	defer proxy.Close()

	proxyURL, _ := url.Parse(proxy.URL)
	// Client trusts ONLY upstream's cert, NOT the MITM CA.
	// If MITM tried to decrypt, TLS handshake would fail!
	upPool := x509.NewCertPool()
	upPool.AddCert(upstream.Certificate())

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs:    upPool,
				ServerName: "127.0.0.1",
			},
		},
	}

	resp, err := client.Get("https://api.bypass.local/ping")
	if err != nil {
		t.Fatalf("bypassed GET failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "bypassed-ok" {
		t.Fatalf("unexpected body: %q", string(body))
	}

	mu.Lock()
	defer mu.Unlock()
	if exchangeCount != 0 {
		t.Fatalf("expected 0 captured exchanges for bypassed host, got %d", exchangeCount)
	}
}

func TestInterceptorFullHTTPSMITM(t *testing.T) {
	ca, err := GenerateCA("Trecta MITM CA", time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqBody, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("echo:" + string(reqBody)))
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)

	var (
		mu       sync.Mutex
		captured []Exchange
	)
	ic := NewInterceptor(Config{
		CA:              ca,
		MaxCaptureBytes: 8,
		OnExchange: func(ex Exchange) {
			mu.Lock()
			captured = append(captured, ex)
			mu.Unlock()
		},
	})

	// RoundTripper that routes all upstream HTTPS dials to the test TLS server.
	upTransport := upstream.Client().Transport.(*http.Transport).Clone()
	upTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upURL.Host)
	}
	upTransport.TLSClientConfig = &tls.Config{
		InsecureSkipVerify: true,
	}

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "expected CONNECT", http.StatusMethodNotAllowed)
			return
		}
		r.Header.Set("X-Trecta-Subject", "agent-1")
		ic.ServeConnect(w, r, (&net.Dialer{}).DialContext, upTransport)
	}))
	defer proxy.Close()

	proxyURL, _ := url.Parse(proxy.URL)
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("failed to append CA PEM")
	}

	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{
				RootCAs: caPool,
			},
		},
	}

	reqPayload := "0123456789abcdef"
	resp, err := client.Post("https://mitm.example.test/v1/items?q=1", "text/plain", strings.NewReader(reqPayload))
	if err != nil {
		t.Fatalf("MITM POST failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	if string(respBody) != "echo:"+reqPayload {
		t.Fatalf("expected full un-truncated client response, got %q", string(respBody))
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(captured)
		mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 1 {
		t.Fatalf("expected 1 captured exchange, got %d", len(captured))
	}
	ex := captured[0]
	if ex.Method != http.MethodPost {
		t.Errorf("expected POST, got %s", ex.Method)
	}
	if ex.Host != "mitm.example.test" {
		t.Errorf("expected host mitm.example.test, got %s", ex.Host)
	}
	if ex.StatusCode != http.StatusCreated {
		t.Errorf("expected status 201, got %d", ex.StatusCode)
	}
	if ex.Subject != "agent-1" {
		t.Errorf("expected subject agent-1, got %q", ex.Subject)
	}
	if string(ex.ReqBody) != "01234567" {
		t.Errorf("expected truncated ReqBody '01234567', got %q", string(ex.ReqBody))
	}
	if string(ex.RespBody) != "echo:012" {
		t.Errorf("expected truncated RespBody 'echo:012', got %q", string(ex.RespBody))
	}
	if ex.RespHeaders.Get("X-Upstream") != "yes" {
		t.Errorf("expected X-Upstream header, got %v", ex.RespHeaders)
	}
}
