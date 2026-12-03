package trectacore_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/transport"
)

func TestConfigLatencyAndSubscriptionValidation(t *testing.T) {
	def := trectacore.DefaultConfig()
	if def.LatencyTest.URL != "https://www.gstatic.com/generate_204" {
		t.Fatalf("unexpected default LatencyTest.URL: %q", def.LatencyTest.URL)
	}
	if def.LatencyTest.GeoURL != "http://ip-api.com/json/?fields=status,country,countryCode,query,isp" {
		t.Fatalf("unexpected default LatencyTest.GeoURL: %q", def.LatencyTest.GeoURL)
	}
	if def.LatencyTest.Interval != 30*time.Second {
		t.Fatalf("unexpected default LatencyTest.Interval: %v", def.LatencyTest.Interval)
	}
	if def.LatencyTest.Timeout != 5*time.Second {
		t.Fatalf("unexpected default LatencyTest.Timeout: %v", def.LatencyTest.Timeout)
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() failed: %v", err)
	}

	t.Run("NegativeLatencyInterval", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		cfg.LatencyTest.Interval = -time.Second
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for negative latency_test.interval")
		}
	})

	t.Run("NegativeLatencyTimeout", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		cfg.LatencyTest.Timeout = -time.Millisecond
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for negative latency_test.timeout")
		}
	})

	t.Run("EmptySubscriptionName", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		cfg.Subscriptions = []trectacore.SubscriptionConfig{
			{Name: "   ", URL: "https://example.com/sub", Enabled: true},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for empty subscription name")
		}
	})

	t.Run("DuplicateSubscriptionName", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		cfg.Subscriptions = []trectacore.SubscriptionConfig{
			{Name: "primary", URL: "https://example.com/a", Enabled: true},
			{Name: " primary ", URL: "https://example.com/b", Enabled: false},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for duplicate subscription name")
		}
	})

	t.Run("EnabledSubscriptionInvalidURLs", func(t *testing.T) {
		badURLs := []string{
			"",
			"   ",
			"ftp://example.com/sub",
			"file:///etc/passwd",
			"https:///missing-host",
			"not-a-url",
		}
		for _, bad := range badURLs {
			cfg := trectacore.DefaultConfig()
			cfg.Subscriptions = []trectacore.SubscriptionConfig{
				{Name: "sub1", URL: bad, Enabled: true},
			}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected error for enabled subscription with bad URL %q", bad)
			}
		}
	})

	t.Run("DisabledSubscriptionAllowsEmptyURLAndValidSubscriptionsPass", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		cfg.Subscriptions = []trectacore.SubscriptionConfig{
			{Name: "draft", URL: "", Enabled: false},
			{Name: "feed-http", URL: "http://127.0.0.1:8080/sub", Enabled: true, UpdateInterval: time.Hour},
			{Name: "feed-https", URL: "https://example.com/feed?format=yaml", Enabled: true, TagPrefix: "hk-"},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid subscriptions to pass, got %v", err)
		}
	})
}

func TestProbeOutboundSuccessAndGeoVariants(t *testing.T) {
	var gotUA atomic.Value
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA.Store(r.Header.Get("User-Agent"))
		switch r.URL.Path {
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		case "/redirect":
			http.Redirect(w, r, "/fail-if-followed", http.StatusFound)
		case "/fail-if-followed":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer probeSrv.Close()

	var geoMode atomic.Value
	geoMode.Store("ip-api")
	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch geoMode.Load().(string) {
		case "ip-api":
			_, _ = io.WriteString(w, `{"status":"success","query":"203.0.113.10","country":"Japan","countryCode":"JP","isp":"Example Fiber"}`)
		case "ipapi-co":
			_, _ = io.WriteString(w, `{"ip":"198.51.100.25","country":"DE","country_name":"Germany","country_code":"DE","org":"AS24940 Hetzner"}`)
		case "plaintext":
			_, _ = io.WriteString(w, "  198.51.100.77 \n")
		case "garbage":
			_, _ = io.WriteString(w, "not valid json or ip")
		case "http-500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "internal error")
		}
	}))
	defer geoSrv.Close()

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.LatencyTest.URL = probeSrv.URL + "/204"
	cfg.LatencyTest.Timeout = 2 * time.Second

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	// Empty outboundName uses DefaultOutbound ("direct") and empty testURL uses cfg.LatencyTest.URL.
	res := eng.ProbeOutbound(context.Background(), "", "", geoSrv.URL)
	if !res.OK || res.Error != "" {
		t.Fatalf("expected OK probe, got %+v", res)
	}
	if res.Outbound != "direct" || res.Type != "direct" || res.TargetURL != cfg.LatencyTest.URL {
		t.Fatalf("unexpected metadata: %+v", res)
	}
	if res.LatencyMS < 1 || res.CheckedAt.IsZero() {
		t.Fatalf("expected LatencyMS >= 1 and CheckedAt set, got %+v", res)
	}
	if ua, _ := gotUA.Load().(string); ua != "trecta-probe/1.0" {
		t.Fatalf("User-Agent = %q, want trecta-probe/1.0", ua)
	}
	if res.ExitIP != "203.0.113.10" || res.Country != "Japan" || res.CountryCode != "JP" || res.ISP != "Example Fiber" {
		t.Fatalf("unexpected ip-api geo fields: %+v", res)
	}

	// Alternate JSON keys (ip, country_name, country_code, org).
	geoMode.Store("ipapi-co")
	res2 := eng.ProbeOutbound(context.Background(), "direct", probeSrv.URL+"/redirect", geoSrv.URL)
	if !res2.OK {
		t.Fatalf("expected 302 status < 400 to succeed without following redirect, got %+v", res2)
	}
	if res2.ExitIP != "198.51.100.25" || res2.Country != "Germany" || res2.CountryCode != "DE" || res2.ISP != "AS24940 Hetzner" {
		t.Fatalf("unexpected ipapi-co geo fields: %+v", res2)
	}

	// Plain-text IP fallback.
	geoMode.Store("plaintext")
	res3 := eng.ProbeOutbound(context.Background(), "direct", probeSrv.URL+"/204", geoSrv.URL)
	if !res3.OK || res3.ExitIP != "198.51.100.77" {
		t.Fatalf("expected plain-text ExitIP 198.51.100.77, got %+v", res3)
	}

	// Geo failure / garbage never fails OK probe.
	for _, mode := range []string{"garbage", "http-500"} {
		geoMode.Store(mode)
		resBadGeo := eng.ProbeOutbound(context.Background(), "direct", probeSrv.URL+"/204", geoSrv.URL)
		if !resBadGeo.OK || resBadGeo.Error != "" {
			t.Fatalf("mode %s should not fail OK probe, got %+v", mode, resBadGeo)
		}
		if resBadGeo.ExitIP != "" || resBadGeo.Country != "" {
			t.Fatalf("mode %s should leave geo empty, got %+v", mode, resBadGeo)
		}
	}

	// Unreachable geoURL also leaves OK intact.
	resNoGeo := eng.ProbeOutbound(context.Background(), "direct", probeSrv.URL+"/204", "http://127.0.0.1:1/unreachable")
	if !resNoGeo.OK || resNoGeo.ExitIP != "" {
		t.Fatalf("unreachable geo should keep OK=true, got %+v", resNoGeo)
	}
}

func TestProbeOutboundErrorsAndTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/err":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/slow":
			select {
			case <-time.After(500 * time.Millisecond):
				w.WriteHeader(http.StatusNoContent)
			case <-r.Context().Done():
			}
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.LatencyTest.Timeout = 2 * time.Second
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "direct", Type: "direct"},
		{Name: "sinkhole", Type: "block"},
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	missing := eng.ProbeOutbound(context.Background(), "does-not-exist", srv.URL, "")
	if missing.OK || !strings.Contains(missing.Error, "unknown outbound") {
		t.Fatalf("expected unknown outbound error, got %+v", missing)
	}

	blocked := eng.ProbeOutbound(context.Background(), "sinkhole", srv.URL, "")
	if blocked.OK || blocked.Error == "" {
		t.Fatalf("expected block outbound probe failure, got %+v", blocked)
	}

	httpErr := eng.ProbeOutbound(context.Background(), "direct", srv.URL+"/err", "")
	if httpErr.OK || httpErr.LatencyMS != 0 || !strings.Contains(httpErr.Error, "503") {
		t.Fatalf("expected HTTP 503 probe failure, got %+v", httpErr)
	}

	tightCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	timedOut := eng.ProbeOutbound(tightCtx, "direct", srv.URL+"/slow", "")
	if timedOut.OK || timedOut.Error == "" {
		t.Fatalf("expected timeout failure, got %+v", timedOut)
	}

	if err := eng.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	afterClose := eng.ProbeOutbound(context.Background(), "direct", srv.URL, "")
	if afterClose.OK || afterClose.Error == "" {
		t.Fatalf("expected failure after engine shutdown, got %+v", afterClose)
	}
}

func TestProbeOutboundSpecificDialerAndBenchmarkOutbounds(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer targetSrv.Close()

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var customDials atomic.Int64

	reg := trectacore.DefaultRegistry()
	reg.Register("mock-probe", func(spec transport.Spec) (transport.Dialer, error) {
		return &probeFuncDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)
			customDials.Add(1)
			select {
			case <-time.After(30 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if spec.Addr == "fail" {
				return nil, fmt.Errorf("dial failed for %s", spec.Name)
			}
			var nd net.Dialer
			return nd.DialContext(ctx, network, addr)
		}}, nil
	})

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "direct", Type: "direct"},
		{Name: "sinkhole", Type: "block"},
	}
	for i := 1; i <= 9; i++ {
		addr := "ok"
		if i == 5 {
			addr = "fail"
		}
		cfg.Outbounds = append(cfg.Outbounds, trectacore.OutboundConfig{
			Name: fmt.Sprintf("node-%02d", i),
			Type: "mock-probe",
			Addr: addr,
		})
	}
	cfg.DefaultOutbound = "direct"

	eng, err := trectacore.New(cfg, trectacore.WithTransportRegistry(reg))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	// Direct ProbeOutbound on a non-default outbound routes specifically through it.
	single := eng.ProbeOutbound(context.Background(), "node-03", targetSrv.URL, "")
	if !single.OK || single.Outbound != "node-03" || single.Type != "mock-probe" {
		t.Fatalf("unexpected single probe result: %+v", single)
	}
	if customDials.Load() != 1 {
		t.Fatalf("expected 1 dial via mock-probe, got %d", customDials.Load())
	}

	// BenchmarkOutbounds skips "block" type and runs remaining 10 outbounds in config order with <= 6 workers.
	results := eng.BenchmarkOutbounds(context.Background(), targetSrv.URL)
	if len(results) != 10 {
		t.Fatalf("expected 10 benchmark results (9 mock-probe + 1 direct, excluding sinkhole), got %d", len(results))
	}

	expectedOrder := []string{
		"direct",
		"node-01", "node-02", "node-03", "node-04", "node-05",
		"node-06", "node-07", "node-08", "node-09",
	}
	for i, wantName := range expectedOrder {
		r := results[i]
		if r.Outbound != wantName {
			t.Fatalf("results[%d].Outbound = %q, want %q", i, r.Outbound, wantName)
		}
		if wantName == "node-05" {
			if r.OK || !strings.Contains(r.Error, "dial failed") {
				t.Fatalf("expected node-05 to fail, got %+v", r)
			}
		} else {
			if !r.OK || r.LatencyMS < 1 {
				t.Fatalf("expected %s to succeed, got %+v", wantName, r)
			}
		}
	}

	if maxInFlight.Load() > 6 {
		t.Fatalf("expected bounded worker concurrency <= 6, saw %d", maxInFlight.Load())
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected concurrent benchmark execution >= 2 in-flight, saw %d", maxInFlight.Load())
	}
}

func TestBenchmarkOutboundsDefaultDirectWhenEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	cfg := &trectacore.Config{
		SSRF: trectacore.SSRFConfig{
			AllowCIDRs: []string{"127.0.0.1/32"},
		},
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	results := eng.BenchmarkOutbounds(context.Background(), srv.URL)
	if len(results) != 1 || results[0].Outbound != "direct" || !results[0].OK {
		t.Fatalf("unexpected benchmark results for empty Outbounds: %+v", results)
	}
}

func TestProbeOutboundGraphRouting(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "direct", Type: "direct"},
		{
			Name: "dag",
			Type: "graph",
			Graph: &trectacore.GraphConfig{
				Entry: "start",
				Nodes: map[string]trectacore.GraphNodeConfig{
					"start": {Default: "direct"},
				},
			},
		},
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	res := eng.ProbeOutbound(context.Background(), "dag", srv.URL, "")
	if !res.OK || res.Outbound != "dag" || res.Type != "graph" || res.LatencyMS < 1 {
		t.Fatalf("expected graph probe to succeed, got %+v", res)
	}
}

type probeFuncDialer struct {
	fn func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (f *probeFuncDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f.fn(ctx, network, addr)
}


func TestBenchmarkGroupAndCheckLeaks(t *testing.T) {
	var geoHits atomic.Int64
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeSrv.Close()

	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		geoHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"query":"203.0.113.55","country":"Singapore","countryCode":"SG","isp":"TestNet"}`))
	}))
	defer geoSrv.Close()

	reg := trectacore.DefaultRegistry()
	reg.Register("mock-bench", func(spec transport.Spec) (transport.Dialer, error) {
		return &probeFuncDialer{fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch spec.Addr {
			case "fast":
				time.Sleep(5 * time.Millisecond)
			case "slow":
				time.Sleep(60 * time.Millisecond)
			case "dead":
				return nil, fmt.Errorf("dead node %s", spec.Name)
			}
			var nd net.Dialer
			return nd.DialContext(ctx, network, addr)
		}}, nil
	})

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.LatencyTest.URL = probeSrv.URL
	cfg.LatencyTest.GeoURL = geoSrv.URL
	cfg.Outbounds = []trectacore.OutboundConfig{
		{Name: "direct", Type: "direct"},
		{Name: "n-slow", Type: "mock-bench", Addr: "slow"},
		{Name: "n-fast", Type: "mock-bench", Addr: "fast"},
		{Name: "n-dead", Type: "mock-bench", Addr: "dead"},
		{
			Name: "auto",
			Type: "pool",
			Pool: &trectacore.PoolConfig{
				Strategy:  "url-test",
				Tolerance: 10,
				Members:   []string{"n-slow", "n-fast", "n-dead"},
			},
		},
	}
	cfg.DefaultOutbound = "auto"

	eng, err := trectacore.New(cfg, trectacore.WithTransportRegistry(reg))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	if _, err := eng.BenchmarkGroup(context.Background(), "missing", probeSrv.URL, ""); err == nil {
		t.Fatal("expected error for missing group")
	}

	res, err := eng.BenchmarkGroup(context.Background(), "auto", probeSrv.URL, geoSrv.URL)
	if err != nil {
		t.Fatalf("BenchmarkGroup: %v", err)
	}
	if res.Leader != "n-fast" {
		t.Fatalf("expected leader n-fast, got %q (results=%+v)", res.Leader, res.Results)
	}
	if len(res.Results) != 3 || !res.Results[0].OK || res.Results[0].Outbound != "n-fast" || res.Results[2].OK {
		t.Fatalf("expected sorted results [n-fast(OK), n-slow(OK), n-dead(!OK)], got %+v", res.Results)
	}
	if res.WinnerGeo == nil || res.WinnerGeo.ExitIP != "203.0.113.55" {
		t.Fatalf("expected WinnerGeo for leader, got %+v", res.WinnerGeo)
	}
	if hits := geoHits.Load(); hits != 1 {
		t.Fatalf("expected geoURL queried once only for winning leader, got %d hits", hits)
	}

	// CheckLeaks: both direct and auto (which uses n-fast) hit the same local geoSrv -> PotentialIPLeak = true.
	leak := eng.CheckLeaks(context.Background())
	if !leak.DirectProbe.OK || !leak.ProxyProbe.OK {
		t.Fatalf("expected both probes OK, got %+v", leak)
	}
	if !leak.PotentialIPLeak {
		t.Fatalf("expected PotentialIPLeak=true when both exit IPs match, got %+v", leak)
	}
	if leak.IPv6Direct || leak.IPv6Proxy {
		t.Fatalf("expected IPv4 exit IPs, got %+v", leak)
	}
}

type closerProbeDialer struct {
	closed *atomic.Bool
	fn     func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *closerProbeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.fn(ctx, network, addr)
}

func (d *closerProbeDialer) Close() error {
	d.closed.Store(true)
	return nil
}

func TestProbeOutboundConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	var closed atomic.Bool
	reg := trectacore.DefaultRegistry()
	reg.Register("mock-closer", func(spec transport.Spec) (transport.Dialer, error) {
		return &closerProbeDialer{
			closed: &closed,
			fn: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var nd net.Dialer
				return nd.DialContext(ctx, network, addr)
			},
		}, nil
	})

	res := trectacore.ProbeOutboundConfig(context.Background(), reg, trectacore.OutboundConfig{
		Name: "node-1",
		Type: "mock-closer",
	}, srv.URL, 2*time.Second)

	if !res.OK {
		t.Fatalf("expected ProbeOutboundConfig OK, got error=%q", res.Error)
	}
	if res.Outbound != "node-1" || res.Type != "mock-closer" || res.LatencyMS <= 0 {
		t.Fatalf("unexpected ProbeOutboundConfig result: %+v", res)
	}
	if !closed.Load() {
		t.Fatal("expected ProbeOutboundConfig to close io.Closer dialer")
	}

	blockRes := trectacore.ProbeOutboundConfig(context.Background(), reg, trectacore.OutboundConfig{
		Name: "block",
		Type: "block",
	}, srv.URL, 2*time.Second)
	if blockRes.OK || blockRes.Error == "" {
		t.Fatalf("expected block outbound probe to fail, got %+v", blockRes)
	}
}
