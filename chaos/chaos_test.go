package chaos

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

func TestChaosLatencyJitterAndCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mw := NewMiddleware(Policy{
		Rules: []Rule{
			{
				Name:       "jitter",
				LatencyMin: 25 * time.Millisecond,
				LatencyMax: 45 * time.Millisecond,
			},
		},
	})
	rt := mw.WrapRoundTripper(srv.Client().Transport)

	// Normal request should take at least LatencyMin.
	start := time.Now()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("roundtrip failed: %v", err)
	}
	resp.Body.Close()
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("expected >= 20ms latency, got %v", elapsed)
	}

	// Context cancellation during jitter should abort early.
	mwLong := NewMiddleware(Policy{
		Rules: []Rule{
			{
				LatencyMin: 2 * time.Second,
				LatencyMax: 2 * time.Second,
			},
		},
	})
	rtLong := mwLong.WrapRoundTripper(srv.Client().Transport)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	reqCancel, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	start = time.Now()
	_, err = rtLong.RoundTrip(reqCancel)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("cancellation took too long: %v", elapsed)
	}
}

func TestChaosDropRate(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mw := NewMiddleware(Policy{
		Rules: []Rule{
			{
				Subjects: []string{"worker-a"},
				DropRate: 1.0,
			},
		},
	})

	rt := mw.WrapRoundTripper(srv.Client().Transport)
	ctx := WithSubject(context.Background(), "worker-a")
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	_, err := rt.RoundTrip(req)
	if !errors.Is(err, ErrInjectedDrop) {
		t.Fatalf("expected ErrInjectedDrop, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected upstream not to be hit, got %d hits", hits.Load())
	}

	// Non-matching subject should pass through.
	ctxOther := WithSubject(context.Background(), "worker-b")
	reqOther, _ := http.NewRequestWithContext(ctxOther, http.MethodGet, srv.URL, nil)
	resp, err := rt.RoundTrip(reqOther)
	if err != nil {
		t.Fatalf("unexpected error for non-matching subject: %v", err)
	}
	resp.Body.Close()
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", hits.Load())
	}

	// Dialer drop test.
	d := mw.WrapDialer(dialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		t.Fatal("underlying dialer should not be called on drop")
		return nil, nil
	}))
	_, err = d.DialContext(ctx, "tcp", "example.com:443")
	if !errors.Is(err, ErrInjectedDrop) {
		t.Fatalf("expected ErrInjectedDrop from dialer, got %v", err)
	}
}

func TestChaosErrorInjectionAndRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Default status code (503) when StatusCodes is empty.
	mwDefault := NewMiddleware(Policy{
		Rules: []Rule{
			{
				ErrorRate:  1.0,
				RetryAfter: 1500 * time.Millisecond,
			},
		},
	})
	rtDefault := mwDefault.WrapRoundTripper(srv.Client().Transport)
	req, _ := http.NewRequest(http.MethodPost, srv.URL, nil)
	resp, err := rtDefault.RoundTrip(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Retry-After"); got != "2" {
		t.Fatalf("expected Retry-After=2, got %q", got)
	}

	// Explicit status codes 429, 502, 503.
	allowed := map[int]bool{429: true, 502: true, 503: true}
	seen := make(map[int]bool)
	mwMulti := NewMiddleware(Policy{
		Rules: []Rule{
			{
				Methods:     []string{"POST"},
				ErrorRate:   1.0,
				StatusCodes: []int{429, 502, 503},
				RetryAfter:  5 * time.Second,
			},
		},
	})
	rtMulti := mwMulti.WrapRoundTripper(srv.Client().Transport)
	for range 60 {
		r, _ := http.NewRequest(http.MethodPost, srv.URL, nil)
		res, err := rtMulti.RoundTrip(r)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		res.Body.Close()
		if !allowed[res.StatusCode] {
			t.Fatalf("unexpected status code %d", res.StatusCode)
		}
		if res.Header.Get("Retry-After") != "5" {
			t.Fatalf("expected Retry-After=5, got %q", res.Header.Get("Retry-After"))
		}
		seen[res.StatusCode] = true
	}
	if len(seen) < 2 {
		t.Fatalf("expected multiple status codes to be sampled, got %v", seen)
	}
}

func TestChaosPredicates(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mw := NewMiddleware(Policy{
		Rules: []Rule{
			{
				Subjects:     []string{"svc-a"},
				DomainSuffix: []string{".example.com"},
				Ports:        []uint16{443},
				Methods:      []string{"POST"},
				Outbounds:    []string{"proxy-1"},
				ErrorRate:    1.0,
				StatusCodes:  []int{502},
			},
		},
	})

	rt := mw.WrapRoundTripper(http.RoundTripper(http.DefaultTransport))

	// Matching all predicates -> injected 502 without dialing external network.
	ctx := WithOutbound(WithSubject(context.Background(), "svc-a"), "proxy-1")
	reqMatch, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.example.com/v1/items", nil)
	resp, err := rt.RoundTrip(reqMatch)
	if err != nil {
		t.Fatalf("expected synthetic 502, got err: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", resp.StatusCode)
	}

	// Wrong method -> passes through to local test server.
	reqLocal, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	respLocal, err := rt.RoundTrip(reqLocal)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	respLocal.Body.Close()
	if respLocal.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("expected pass-through 200, got %d", respLocal.StatusCode)
	}
}

func TestChaosRateLimitConcurrency(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mw := NewMiddleware(Policy{
		Rules: []Rule{
			{
				RateLimitRPS: 5,
				Burst:        3,
				RetryAfter:   time.Second,
			},
		},
	})
	rt := mw.WrapRoundTripper(srv.Client().Transport)

	const total = 12
	var okCount, limitedCount atomic.Int32
	var wg sync.WaitGroup
	wg.Add(total)
	for range total {
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusTooManyRequests:
				limitedCount.Add(1)
			default:
				t.Errorf("unexpected status %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()

	if okCount.Load() != 3 {
		t.Fatalf("expected exactly 3 burst requests to succeed, got %d", okCount.Load())
	}
	if limitedCount.Load() != total-3 {
		t.Fatalf("expected %d rate-limited requests, got %d", total-3, limitedCount.Load())
	}

	// Dialer rate limit returns ErrRateLimited once burst is exhausted.
	mwDial := NewMiddleware(Policy{
		Rules: []Rule{
			{
				Host:         "127.0.0.1",
				RateLimitRPS: 1,
				Burst:        1,
			},
		},
	})
	d := mwDial.WrapDialer(dialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}))
	c, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatalf("first dial should succeed: %v", err)
	}
	c.Close()

	_, err = d.DialContext(context.Background(), "tcp", "127.0.0.1:8080")
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on second dial, got %v", err)
	}
}

func TestChaosBandwidthThrottling(t *testing.T) {
	// 10 KB/s; initial burst is bps/4 = 2500 bytes, so writing 5000 bytes
	// requires waiting for ~2500 bytes (~250ms).
	const bps = 10_000
	const payloadSize = 5000

	mw := NewMiddleware(Policy{
		Rules: []Rule{
			{
				BandwidthBps: bps,
			},
		},
	})

	d := mw.WrapDialer(dialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			_, _ = io.Copy(io.Discard, c2)
		}()
		return c1, nil
	}))

	conn, err := d.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	payload := []byte(strings.Repeat("a", payloadSize))
	start := time.Now()
	n, err := conn.Write(payload)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if n != payloadSize {
		t.Fatalf("wrote %d bytes, want %d", n, payloadSize)
	}
	if elapsed < 150*time.Millisecond {
		t.Fatalf("expected throttled write to take >= 150ms, took %v", elapsed)
	}
}
