package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestDNSResponse(query []byte, ips []netip.Addr, ttl uint32, rcode uint16, useCompression bool) []byte {
	id := binary.BigEndian.Uint16(query[0:2])
	// Find end of question section
	off := 12
	for off < len(query) && query[off] != 0 {
		off += 1 + int(query[off])
	}
	off++ // zero byte
	qtype := binary.BigEndian.Uint16(query[off : off+2])
	qend := off + 4

	var matching []netip.Addr
	for _, ip := range ips {
		if qtype == qtypeA && ip.Is4() {
			matching = append(matching, ip)
		} else if qtype == qtypeAAAA && ip.Is6() {
			matching = append(matching, ip)
		}
	}

	resp := make([]byte, qend)
	copy(resp, query[:qend])
	binary.BigEndian.PutUint16(resp[0:2], id)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180|(rcode&0x000F))
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(matching)))

	for _, ip := range matching {
		if useCompression {
			// Pointer to QNAME at offset 12
			resp = append(resp, 0xC0, 0x0C)
		} else {
			resp = append(resp, query[12:off]...)
		}
		var rrHead [10]byte
		if ip.Is4() {
			binary.BigEndian.PutUint16(rrHead[0:2], qtypeA)
			binary.BigEndian.PutUint16(rrHead[2:4], qclassIN)
			binary.BigEndian.PutUint32(rrHead[4:8], ttl)
			binary.BigEndian.PutUint16(rrHead[8:10], 4)
			resp = append(resp, rrHead[:]...)
			b := ip.As4()
			resp = append(resp, b[:]...)
		} else {
			binary.BigEndian.PutUint16(rrHead[0:2], qtypeAAAA)
			binary.BigEndian.PutUint16(rrHead[2:4], qclassIN)
			binary.BigEndian.PutUint32(rrHead[4:8], ttl)
			binary.BigEndian.PutUint16(rrHead[8:10], 16)
			resp = append(resp, rrHead[:]...)
			b := ip.As16()
			resp = append(resp, b[:]...)
		}
	}
	return resp
}

func startMockUDPDNS(t *testing.T, handler func([]byte) []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			go func(r []byte, peer net.Addr) {
				resp := handler(r)
				if resp != nil {
					_, _ = pc.WriteTo(resp, peer)
				}
			}(req, addr)
		}
	}()

	return "udp://" + pc.LocalAddr().String()
}

func startMockTCPDNS(t *testing.T, handler func([]byte) []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveLengthPrefixedDNS(conn, handler)
		}
	}()

	return "tcp://" + ln.Addr().String()
}

func generateTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, pool
}

func startMockTLSDNS(t *testing.T, handler func([]byte) []byte) (string, *x509.CertPool) {
	t.Helper()
	cert, pool := generateTestCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveLengthPrefixedDNS(conn, handler)
		}
	}()

	return "tls://" + ln.Addr().String(), pool
}

func serveLengthPrefixedDNS(conn net.Conn, handler func([]byte) []byte) {
	defer conn.Close()
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	req := make([]byte, n)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	resp := handler(req)
	if resp == nil {
		return
	}
	out := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
	copy(out[2:], resp)
	_, _ = conn.Write(out)
}

func startMockDoHDNS(t *testing.T, handler func([]byte) []byte) (string, *http.Client) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req []byte
		var err error
		switch r.Method {
		case http.MethodPost:
			if r.Header.Get("Content-Type") != "application/dns-message" {
				http.Error(w, "bad content-type", http.StatusUnsupportedMediaType)
				return
			}
			req, err = io.ReadAll(r.Body)
		case http.MethodGet:
			raw := r.URL.Query().Get("dns")
			req, err = base64.RawURLEncoding.DecodeString(raw)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := handler(req)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, srv.Client()
}

func TestSplitResolverProtocols(t *testing.T) {
	ips := []netip.Addr{
		netip.MustParseAddr("192.0.2.10"),
		netip.MustParseAddr("2001:db8::10"),
	}
	handler := func(q []byte) []byte {
		return buildTestDNSResponse(q, ips, 60, 0, true)
	}

	udpUp := startMockUDPDNS(t, handler)
	tcpUp := startMockTCPDNS(t, handler)
	tlsUp, tlsPool := startMockTLSDNS(t, handler)
	dohUp, dohClient := startMockDoHDNS(t, handler)

	t.Run("UDP", func(t *testing.T) {
		r, err := NewSplitResolver(Config{DefaultUpstreams: []string{udpUp}})
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.LookupIP(context.Background(), "ip", "example.com")
		if err != nil {
			t.Fatalf("LookupIP: %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("got %v, want 2 addrs", got)
		}
	})

	t.Run("TCP", func(t *testing.T) {
		r, err := NewSplitResolver(Config{DefaultUpstreams: []string{tcpUp}})
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.LookupIP(context.Background(), "ip4", "example.com")
		if err != nil {
			t.Fatalf("LookupIP: %v", err)
		}
		if len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.10") {
			t.Fatalf("got %v, want 192.0.2.10", got)
		}
	})

	t.Run("DoT", func(t *testing.T) {
		r, err := NewSplitResolver(Config{
			DefaultUpstreams: []string{tlsUp},
			TLSConfig:        &tls.Config{RootCAs: tlsPool},
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.LookupIP(context.Background(), "ip6", "example.com")
		if err != nil {
			t.Fatalf("LookupIP: %v", err)
		}
		if len(got) != 1 || got[0] != netip.MustParseAddr("2001:db8::10") {
			t.Fatalf("got %v, want 2001:db8::10", got)
		}
	})

	t.Run("DoH_POST", func(t *testing.T) {
		r, err := NewSplitResolver(Config{
			DefaultUpstreams: []string{dohUp},
			HTTPClient:       dohClient,
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.LookupIP(context.Background(), "ip4", "example.com")
		if err != nil {
			t.Fatalf("LookupIP: %v", err)
		}
		if len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.10") {
			t.Fatalf("got %v", got)
		}
	})

	t.Run("DoH_GET", func(t *testing.T) {
		r, err := NewSplitResolver(Config{
			DefaultUpstreams: []string{dohUp},
			HTTPClient:       dohClient,
			DoHUseGET:        true,
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.LookupIP(context.Background(), "ip4", "example.com")
		if err != nil {
			t.Fatalf("LookupIP: %v", err)
		}
		if len(got) != 1 || got[0] != netip.MustParseAddr("192.0.2.10") {
			t.Fatalf("got %v", got)
		}
	})
}

func TestSplitResolverSuffixRouting(t *testing.T) {
	defaultUp := startMockUDPDNS(t, func(q []byte) []byte {
		return buildTestDNSResponse(q, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 60, 0, true)
	})
	corpUp := startMockUDPDNS(t, func(q []byte) []byte {
		return buildTestDNSResponse(q, []netip.Addr{netip.MustParseAddr("10.0.0.1")}, 60, 0, true)
	})
	svcCorpUp := startMockUDPDNS(t, func(q []byte) []byte {
		return buildTestDNSResponse(q, []netip.Addr{netip.MustParseAddr("10.0.1.1")}, 60, 0, true)
	})

	r, err := NewSplitResolver(Config{
		DefaultUpstreams: []string{defaultUp},
		Rules: []Rule{
			{DomainSuffix: "corp.local", Upstreams: []string{corpUp}},
			{DomainSuffix: ".svc.corp.local.", Upstreams: []string{svcCorpUp}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		host string
		want string
	}{
		{"public.example.org", "1.1.1.1"},
		{"api.corp.local", "10.0.0.1"},
		{"corp.local", "10.0.0.1"},
		{"db.svc.corp.local.", "10.0.1.1"},
	}

	for _, tc := range cases {
		got, err := r.LookupIP(context.Background(), "ip4", tc.host)
		if err != nil {
			t.Fatalf("LookupIP(%q): %v", tc.host, err)
		}
		if len(got) != 1 || got[0] != netip.MustParseAddr(tc.want) {
			t.Fatalf("LookupIP(%q) = %v, want %s", tc.host, got, tc.want)
		}
	}
}

func TestSplitResolverTTLCacheAndExpiry(t *testing.T) {
	var hits atomic.Int32
	up := startMockUDPDNS(t, func(q []byte) []byte {
		n := hits.Add(1)
		ip := netip.MustParseAddr("192.0.2.1")
		if n > 1 {
			ip = netip.MustParseAddr("192.0.2.2")
		}
		return buildTestDNSResponse(q, []netip.Addr{ip}, 10, 0, true)
	})

	var mu sync.Mutex
	now := time.Unix(1700000000, 0)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	r, err := NewSplitResolver(Config{
		DefaultUpstreams: []string{up},
		MinTTL:           5 * time.Second,
		MaxTTL:           30 * time.Second,
		Now:              nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	got1, err := r.LookupIP(context.Background(), "ip4", "cache.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got1[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("got1 = %v", got1)
	}

	advance(5 * time.Second)
	got2, err := r.LookupIP(context.Background(), "ip4", "cache.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got2[0] != netip.MustParseAddr("192.0.2.1") || hits.Load() != 1 {
		t.Fatalf("expected cache hit, got %v, hits=%d", got2, hits.Load())
	}

	advance(6 * time.Second) // total 11s > 10s TTL
	got3, err := r.LookupIP(context.Background(), "ip4", "cache.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got3[0] != netip.MustParseAddr("192.0.2.2") || hits.Load() != 2 {
		t.Fatalf("expected cache refresh, got %v, hits=%d", got3, hits.Load())
	}
}

func TestSplitResolverSingleflight(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})

	up := startMockUDPDNS(t, func(q []byte) []byte {
		if hits.Add(1) == 1 {
			close(started)
			<-release
		}
		return buildTestDNSResponse(q, []netip.Addr{netip.MustParseAddr("198.51.100.7")}, 60, 0, true)
	})

	r, err := NewSplitResolver(Config{DefaultUpstreams: []string{up}})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs, err := r.LookupIP(context.Background(), "ip4", "herd.example.com")
			if err != nil {
				errs <- err
				return
			}
			if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("198.51.100.7") {
				errs <- errors.New("unexpected addrs")
			}
		}()
	}

	<-started
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("worker error: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream query via singleflight, got %d", hits.Load())
	}
}

func TestSplitResolverErrorsAndLiterals(t *testing.T) {
	nxUp := startMockUDPDNS(t, func(q []byte) []byte {
		return buildTestDNSResponse(q, nil, 0, 3, true)
	})

	r, err := NewSplitResolver(Config{DefaultUpstreams: []string{nxUp}})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := r.LookupIP(context.Background(), "tcp", "example.com"); !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("expected ErrUnsupportedNetwork, got %v", err)
	}
	if _, err := r.LookupIP(context.Background(), "ip4", ""); !errors.Is(err, ErrInvalidHost) {
		t.Fatalf("expected ErrInvalidHost, got %v", err)
	}
	if _, err := r.LookupIP(context.Background(), "ip4", "missing.example.com"); !errors.Is(err, ErrNameNotFound) {
		t.Fatalf("expected ErrNameNotFound, got %v", err)
	}

	gotLit, err := r.LookupIP(context.Background(), "ip4", "127.0.0.1")
	if err != nil || len(gotLit) != 1 || gotLit[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("literal lookup failed: %v %v", gotLit, err)
	}

	// Compression pointer loop protection
	loopMsg := []byte{
		0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x0C,
	}
	if _, _, err := readDNSName(loopMsg, 12); err == nil {
		t.Fatal("expected compression loop error")
	}
}

func TestSplitResolverBoundedCache(t *testing.T) {
	r, err := NewSplitResolver(Config{DefaultUpstreams: []string{"system"}})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.1")
	total := maxDNSCacheEntries + 512
	for i := 0; i < total; i++ {
		r.putCached(fmt.Sprintf("ip4\x00host-%d.example.com", i), []netip.Addr{ip}, time.Minute)
	}
	r.cacheMu.RLock()
	gotLen := len(r.cache)
	r.cacheMu.RUnlock()
	if gotLen > maxDNSCacheEntries {
		t.Fatalf("cache grew beyond limit: len=%d max=%d", gotLen, maxDNSCacheEntries)
	}
}

func TestSplitResolverLRUEviction(t *testing.T) {
	var hits atomic.Int32
	up := startMockUDPDNS(t, func(q []byte) []byte {
		hits.Add(1)
		return buildTestDNSResponse(q, []netip.Addr{netip.MustParseAddr("192.0.2.50")}, 60, 0, true)
	})

	r, err := NewSplitResolver(Config{
		DefaultUpstreams: []string{up},
		MaxCacheEntries:  2,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Insert a.example, then b.example.
	if _, err := r.LookupIP(context.Background(), "ip4", "a.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.LookupIP(context.Background(), "ip4", "b.example"); err != nil {
		t.Fatal(err)
	}
	// Access a.example so b.example becomes LRU.
	if _, err := r.LookupIP(context.Background(), "ip4", "a.example"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 upstream hits, got %d", hits.Load())
	}

	// Insert c.example -> evicts b.example.
	if _, err := r.LookupIP(context.Background(), "ip4", "c.example"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 3 upstream hits, got %d", hits.Load())
	}

	// a.example should still be cached (hits remains 3).
	if _, err := r.LookupIP(context.Background(), "ip4", "a.example"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 3 {
		t.Fatalf("expected a.example to remain cached, hits=%d", hits.Load())
	}

	// b.example should have been evicted (hits becomes 4).
	if _, err := r.LookupIP(context.Background(), "ip4", "b.example"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 4 {
		t.Fatalf("expected b.example to be evicted, hits=%d", hits.Load())
	}
}

func TestSplitResolverNegativeCache(t *testing.T) {
	var hits atomic.Int32
	up := startMockUDPDNS(t, func(q []byte) []byte {
		if hits.Add(1) == 1 {
			return buildTestDNSResponse(q, nil, 0, 3, true) // NXDOMAIN
		}
		return buildTestDNSResponse(q, []netip.Addr{netip.MustParseAddr("198.51.100.9")}, 60, 0, true)
	})

	var mu sync.Mutex
	now := time.Unix(1700000000, 0)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	r, err := NewSplitResolver(Config{
		DefaultUpstreams: []string{up},
		NegativeTTL:      10 * time.Second,
		Now:              nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := r.LookupIP(context.Background(), "ip4", "neg.example.com"); !errors.Is(err, ErrNameNotFound) {
		t.Fatalf("expected ErrNameNotFound, got %v", err)
	}
	// Second lookup within NegativeTTL should hit negative cache.
	if _, err := r.LookupIP(context.Background(), "ip4", "neg.example.com"); !errors.Is(err, ErrNameNotFound) {
		t.Fatalf("expected cached ErrNameNotFound, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit due to negative cache, got %d", hits.Load())
	}

	// Advance past NegativeTTL -> should query upstream again and succeed.
	advance(11 * time.Second)
	got, err := r.LookupIP(context.Background(), "ip4", "neg.example.com")
	if err != nil {
		t.Fatalf("expected resolution after negative TTL expiry, got %v", err)
	}
	if len(got) != 1 || got[0] != netip.MustParseAddr("198.51.100.9") || hits.Load() != 2 {
		t.Fatalf("unexpected result after negative cache expiry: %v hits=%d", got, hits.Load())
	}
}

func TestSplitResolverPerDomainBudget(t *testing.T) {
	up := startMockUDPDNS(t, func(q []byte) []byte {
		// Return SERVFAIL (rcode 2) so results are not cached and hit budget.
		return buildTestDNSResponse(q, nil, 0, 2, true)
	})

	var mu sync.Mutex
	now := time.Unix(1700000000, 0)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	r, err := NewSplitResolver(Config{
		DefaultUpstreams:    []string{up},
		PerDomainMaxQueries: 2,
		PerDomainWindow:     30 * time.Second,
		Now:                 nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		_, err := r.LookupIP(context.Background(), "ip4", "flood.example.com")
		if err == nil || errors.Is(err, ErrRateLimited) {
			t.Fatalf("call %d should reach upstream, got %v", i+1, err)
		}
	}

	_, err = r.LookupIP(context.Background(), "ip4", "flood.example.com")
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on 3rd query, got %v", err)
	}

	// Advance past window -> budget resets.
	advance(31 * time.Second)
	_, err = r.LookupIP(context.Background(), "ip4", "flood.example.com")
	if errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected budget reset after window, got %v", err)
	}
}

func TestSplitResolverSingleflightContextIsolation(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})

	up := startMockUDPDNS(t, func(q []byte) []byte {
		close(started)
		<-release
		return buildTestDNSResponse(q, []netip.Addr{netip.MustParseAddr("203.0.113.5")}, 60, 0, true)
	})

	r, err := NewSplitResolver(Config{
		DefaultUpstreams: []string{up},
		QueryTimeout:     500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Leader cancels its own context, but waiter2 must still succeed.
	leaderCtx, leaderCancel := context.WithCancel(context.Background())
	leaderErrCh := make(chan error, 1)
	go func() {
		_, err := r.LookupIP(leaderCtx, "ip4", "slow.example.com")
		leaderErrCh <- err
	}()

	<-started

	// Waiter 1 has a short timeout and must return context.DeadlineExceeded without waiting for release.
	waiter1Ctx, waiter1Cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer waiter1Cancel()
	if _, err := r.LookupIP(waiter1Ctx, "ip4", "slow.example.com"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected waiter1 DeadlineExceeded, got %v", err)
	}

	// Waiter 2 waits with background context while leader cancels.
	waiter2Ch := make(chan []netip.Addr, 1)
	waiter2ErrCh := make(chan error, 1)
	go func() {
		addrs, err := r.LookupIP(context.Background(), "ip4", "slow.example.com")
		waiter2Ch <- addrs
		waiter2ErrCh <- err
	}()

	leaderCancel()
	if err := <-leaderErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected leader context.Canceled, got %v", err)
	}

	close(release)
	if err := <-waiter2ErrCh; err != nil {
		t.Fatalf("expected waiter2 to succeed despite leader cancel, got %v", err)
	}
	addrs := <-waiter2Ch
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("unexpected waiter2 addrs: %v", addrs)
	}
}

func TestSplitResolverOnResolvedIPHook(t *testing.T) {
	var hits atomic.Int32
	up := startMockUDPDNS(t, func(q []byte) []byte {
		hits.Add(1)
		return buildTestDNSResponse(q, []netip.Addr{netip.MustParseAddr("10.0.0.5")}, 60, 0, true)
	})

	errBlocked := errors.New("ssrf: private IP blocked")
	r, err := NewSplitResolver(Config{
		DefaultUpstreams: []string{up},
		OnResolvedIP: func(domain string, ip netip.Addr) error {
			if ip.IsPrivate() {
				return errBlocked
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := r.LookupIP(context.Background(), "ip4", "internal.example.com"); !errors.Is(err, errBlocked) {
		t.Fatalf("expected errBlocked, got %v", err)
	}
	// Blocked IP must not be cached, so a second lookup still queries upstream and fails.
	if _, err := r.LookupIP(context.Background(), "ip4", "internal.example.com"); !errors.Is(err, errBlocked) {
		t.Fatalf("expected errBlocked on second call, got %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 upstream hits (blocked IP not cached), got %d", hits.Load())
	}
}

func TestSplitResolverDoHBlocksRedirects(t *testing.T) {
	var targetHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
	}))
	defer dohSrv.Close()

	r, err := NewSplitResolver(Config{
		DefaultUpstreams: []string{dohSrv.URL},
	})
	if err != nil {
		t.Fatalf("NewSplitResolver: %v", err)
	}
	_, err = r.LookupIP(context.Background(), "ip4", "example.com")
	if err == nil {
		t.Fatal("expected error when DoH server returns 302 redirect")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("expected 0 hits on redirect target, got %d", targetHits.Load())
	}
}

func TestReviewFallbackAndTruncation(t *testing.T) {
	answer := func(q []byte) []byte {
		return buildTestDNSResponse(q, []netip.Addr{netip.MustParseAddr("192.0.2.1")}, 60, 0, true)
	}
	tcp := startMockTCPDNS(t, answer)
	pc, err := net.ListenPacket("udp", tcp[len("tcp://"):])
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1024)
		n, a, err := pc.ReadFrom(buf)
		if err == nil {
			buf[2] |= 0x82
			pc.WriteTo(buf[:n], a)
		}
	}()
	slow, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	r, err := NewSplitResolver(Config{QueryTimeout: time.Second, DefaultUpstreams: []string{"udp://" + slow.LocalAddr().String(), "udp://" + pc.LocalAddr().String()}})
	if err != nil {
		t.Fatal(err)
	}
	ips, err := r.LookupIP(context.Background(), "ip4", "demo.invalid")
	if err != nil || len(ips) != 1 {
		t.Fatal(ips, err)
	}
}
