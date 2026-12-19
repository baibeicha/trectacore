package trectacore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/transport"
)

const (
	defaultProbeURL         = "https://www.gstatic.com/generate_204"
	defaultProbeTimeout     = 5 * time.Second
	probeUserAgent          = "trecta-probe/1.0"
	maxProbeGeoBodyBytes    = 16 * 1024
	defaultBenchmarkWorkers = 6
	groupBenchmarkWorkers   = 10
)

// ProbeResult reports the outcome of an active outbound latency and optional exit Geo/IP check.
type ProbeResult struct {
	Outbound    string    `json:"outbound"`
	Type        string    `json:"type,omitempty"`
	TargetURL   string    `json:"target_url,omitempty"`
	LatencyMS   int64     `json:"latency_ms"`
	OK          bool      `json:"ok"`
	Error       string    `json:"error,omitempty"`
	ExitIP      string    `json:"exit_ip,omitempty"`
	Country     string    `json:"country,omitempty"`
	CountryCode string    `json:"country_code,omitempty"`
	ISP         string    `json:"isp,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
}

// ProbeOutbound performs a one-shot HTTP GET through the named outbound (or
// DefaultOutbound when outboundName is empty) to measure round-trip latency
// and, if OK and geoURL is non-empty, resolves exit IP and Geo metadata.
func (e *Engine) ProbeOutbound(ctx context.Context, outboundName, testURL, geoURL string) ProbeResult {
	if ctx == nil {
		ctx = context.Background()
	}
	res := ProbeResult{
		Outbound:  outboundName,
		CheckedAt: time.Now(),
	}
	if e == nil || e.closed.Load() {
		res.Error = ErrEngineClosed.Error()
		return res
	}
	st := e.acquire()
	defer st.release()
	if st == nil {
		res.Error = ErrEngineClosed.Error()
		return res
	}

	return probeInGeneration(ctx, st, nil, outboundName, testURL, geoURL)
}

// The caller owns a reference to st for the entire batch, including exit geo.
func probeInGeneration(ctx context.Context, st *runtimeState, group *PoolConfig, outboundName, testURL, geoURL string) ProbeResult {
	res := ProbeResult{Outbound: outboundName, CheckedAt: time.Now()}
	if outboundName == "" {
		outboundName = st.cfg.DefaultOutbound
		res.Outbound = outboundName
	}
	if obCfg, ok := st.outboundCfgs[outboundName]; ok {
		res.Type = obCfg.Type
	} else if outboundName == "block" {
		res.Type = "block"
	}

	timeout := st.cfg.LatencyTest.Timeout
	if group != nil {
		if group.Timeout > 0 {
			timeout = group.Timeout
		}
		if testURL == "" {
			testURL = group.URL
		}
	}
	if testURL == "" {
		testURL = st.cfg.LatencyTest.URL
	}
	if testURL == "" {
		testURL = defaultProbeURL
	}

	dialer, err := resolveProbeDialer(ctx, st, outboundName, testURL)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.TargetURL = testURL

	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr, err := executeHTTPProbe(probeCtx, dialer, testURL, &res)
	if tr != nil {
		defer tr.CloseIdleConnections()
	}
	if err != nil {
		res.Error = err.Error()
		return res
	}

	if geoURL != "" {
		geoClient := &http.Client{Transport: tr}
		fetchProbeGeo(probeCtx, geoClient, geoURL, &res)
	}
	return res
}

// ProbeOutboundConfig performs a standalone one-shot HTTP GET probe against an
// OutboundConfig without requiring a running Engine. If reg is nil,
// DefaultRegistry() is used. Any io.Closer dialer is closed before returning.
func ProbeOutboundConfig(ctx context.Context, reg *transport.Registry, ob OutboundConfig, testURL string, timeout time.Duration) ProbeResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if testURL == "" {
		testURL = defaultProbeURL
	}
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	res := ProbeResult{
		Outbound:  ob.Name,
		Type:      ob.Type,
		TargetURL: testURL,
		CheckedAt: time.Now(),
	}
	if strings.EqualFold(ob.Type, "block") || ob.Name == "block" {
		res.Error = ErrOutboundBlocked.Error()
		return res
	}
	if reg == nil {
		reg = DefaultRegistry()
	}

	dialer, err := reg.Build(OutboundSpec(ob, timeout, nil, nil, nil, nil))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if closer, ok := dialer.(io.Closer); ok {
		defer closer.Close()
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr, err := executeHTTPProbe(probeCtx, dialer, testURL, &res)
	if tr != nil {
		defer tr.CloseIdleConnections()
	}
	if err != nil {
		res.Error = err.Error()
		return res
	}
	return res
}

func executeHTTPProbe(ctx context.Context, dialer transport.Dialer, testURL string, res *ProbeResult) (*http.Transport, error) {
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, addr)
		},
		DisableKeepAlives: true,
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	if err != nil {
		return tr, err
	}
	req.Header.Set("User-Agent", probeUserAgent)

	probeClient := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, err := probeClient.Do(req)
	rtt := time.Since(start)
	if err != nil {
		return tr, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest {
		return tr, fmt.Errorf("http status %d", resp.StatusCode)
	}

	res.OK = true
	res.LatencyMS = max(int64(1), rtt.Milliseconds())
	return tr, nil
}

// BenchmarkOutbounds probes all configured non-"block" outbounds concurrently
// with bounded parallelism and returns results in configuration order.
func (e *Engine) BenchmarkOutbounds(ctx context.Context, testURL string) []ProbeResult {
	if e == nil || e.closed.Load() {
		return nil
	}
	st := e.acquire()
	defer st.release()
	if st == nil {
		return nil
	}

	names := make([]string, 0, len(st.cfg.Outbounds))
	for _, ob := range st.cfg.Outbounds {
		if strings.EqualFold(ob.Type, "block") || ob.Name == "block" {
			continue
		}
		names = append(names, ob.Name)
	}
	if len(names) == 0 && len(st.cfg.Outbounds) == 0 {
		if _, ok := st.outbounds["direct"]; ok {
			names = append(names, "direct")
		}
	}

	results := make([]ProbeResult, len(names))
	if len(names) == 0 {
		return results
	}

	workers := min(defaultBenchmarkWorkers, len(names))
	jobs := make(chan int, len(names))
	for i := range names {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = e.ProbeOutbound(ctx, names[idx], testURL, "")
			}
		}()
	}
	wg.Wait()
	return results
}

func resolveProbeDialer(ctx context.Context, st *runtimeState, outboundName, testURL string) (transport.Dialer, error) {
	if outboundName == "block" {
		return nil, ErrOutboundBlocked
	}
	if dialer, ok := st.outbounds[outboundName]; ok {
		return dialer, nil
	}
	if g, isGraph := st.graphs[outboundName]; isGraph {
		var host, path string
		var port uint16 = 80
		if u, err := url.Parse(testURL); err == nil {
			host = u.Hostname()
			path = u.Path
			port = resolvePort(u.Scheme, u.Port())
		}
		in := (*Engine)(nil).buildRouterInput(ctx, pipeline.Subject{}, "http", "tcp", host, port, http.MethodGet, testURL, path, nil, "")
		hops, err := g.Resolve(in, st.validOutbounds)
		if err != nil {
			return nil, fmt.Errorf("trectacore: resolve graph %q: %w", outboundName, err)
		}
		if len(hops) == 1 && hops[0] == "block" {
			return nil, ErrOutboundBlocked
		}
		return buildDynamicChain(st, hops, in)
	}
	return nil, fmt.Errorf("unknown outbound %q", outboundName)
}

type probeGeoPayload struct {
	Query       string `json:"query"`
	IP          string `json:"ip"`
	Country     string `json:"country"`
	CountryName string `json:"country_name"`
	CountryCode string `json:"countryCode"`
	CountryISO  string `json:"country_code"`
	ISP         string `json:"isp"`
	Org         string `json:"org"`
}

func fetchProbeGeo(ctx context.Context, client *http.Client, geoURL string, res *ProbeResult) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, geoURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", probeUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeGeoBodyBytes))
		return
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeGeoBodyBytes))
	if err != nil {
		return
	}
	parseProbeGeoBody(raw, res)
}

func parseProbeGeoBody(raw []byte, res *ProbeResult) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return
	}

	if trimmed[0] == '{' {
		var payload probeGeoPayload
		if err := json.Unmarshal(trimmed, &payload); err == nil {
			res.ExitIP = firstNonEmptyTrimmed(payload.Query, payload.IP)
			res.Country = firstNonEmptyTrimmed(payload.CountryName, payload.Country)
			res.CountryCode = firstNonEmptyTrimmed(payload.CountryCode, payload.CountryISO)
			res.ISP = firstNonEmptyTrimmed(payload.ISP, payload.Org)
			return
		}
	}

	if ip := net.ParseIP(string(trimmed)); ip != nil {
		res.ExitIP = ip.String()
	}
}

func firstNonEmptyTrimmed(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// GroupBenchmarkResult reports the outcome of benchmarking all members of a proxy group/pool.
type GroupBenchmarkResult struct {
	Group     string        `json:"group"`
	Strategy  string        `json:"strategy"`
	Leader    string        `json:"leader"`
	Results   []ProbeResult `json:"results"`
	WinnerGeo *ProbeResult  `json:"winner_geo,omitempty"`
	CheckedAt time.Time     `json:"checked_at"`
}

// BenchmarkGroup concurrently probes every member of groupName against testURL,
// updates the live pool's latency/health state via UpdateBatch, sorts results
// fastest-first, and queries geoURL once only for the winning Leader.
func (e *Engine) BenchmarkGroup(ctx context.Context, groupName, testURL, geoURL string) (GroupBenchmarkResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if e == nil || e.closed.Load() {
		return GroupBenchmarkResult{}, ErrEngineClosed
	}
	st := e.acquire()
	defer st.release()
	if st == nil {
		return GroupBenchmarkResult{}, ErrEngineClosed
	}
	p, ok := st.pools[groupName]
	if !ok {
		return GroupBenchmarkResult{}, fmt.Errorf("trectacore: group %q not found", groupName)
	}

	group := st.outboundCfgs[groupName].Pool
	status := p.Status()
	results := make([]ProbeResult, len(status.Members))
	if len(status.Members) > 0 {
		workers := min(groupBenchmarkWorkers, len(status.Members))
		jobs := make(chan int, len(status.Members))
		for i := range status.Members {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				for idx := range jobs {
					results[idx] = probeInGeneration(ctx, st, group, status.Members[idx].Name, testURL, "")
				}
			}()
		}
		wg.Wait()
	}

	if err := ctx.Err(); err != nil {
		return GroupBenchmarkResult{Group: groupName, Results: results}, err
	}
	latencies := make(map[string]time.Duration, len(results))
	dead := make(map[string]bool)
	for _, r := range results {
		if r.OK {
			latencies[r.Outbound] = time.Duration(r.LatencyMS) * time.Millisecond
		} else {
			dead[r.Outbound] = true
		}
	}
	p.UpdateBatch(latencies, dead)
	if p.Leader() != status.Leader {
		st.selection.Add(1)
		st.closeIdleTransports()
	}

	slices.SortFunc(results, func(a, b ProbeResult) int {
		if a.OK != b.OK {
			if a.OK {
				return -1
			}
			return 1
		}
		if a.LatencyMS != b.LatencyMS {
			if a.LatencyMS < b.LatencyMS {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Outbound, b.Outbound)
	})

	updated := p.Status()
	var winnerGeo *ProbeResult
	if geoURL != "" && updated.Leader != "" {
		leaderOK := false
		for _, r := range results {
			if r.Outbound == updated.Leader && r.OK {
				leaderOK = true
				break
			}
		}
		if leaderOK {
			geoRes := probeInGeneration(ctx, st, group, updated.Leader, testURL, geoURL)
			winnerGeo = &geoRes
		}
	}

	return GroupBenchmarkResult{
		Group:     groupName,
		Strategy:  updated.Strategy,
		Leader:    updated.Leader,
		Results:   results,
		WinnerGeo: winnerGeo,
		CheckedAt: time.Now(),
	}, nil
}

// LeakCheckResult compares direct vs. active proxy exit IPs to detect potential IP/IPv6 leaks.
type LeakCheckResult struct {
	DirectProbe     ProbeResult `json:"direct_probe"`
	ProxyProbe      ProbeResult `json:"proxy_probe"`
	IPv6Direct      bool        `json:"ipv6_direct"`
	IPv6Proxy       bool        `json:"ipv6_proxy"`
	PotentialIPLeak bool        `json:"potential_ip_leak"`
	CheckedAt       time.Time   `json:"checked_at"`
}

// CheckLeaks probes both "direct" and the active proxy outbound against the
// configured LatencyTest URL/GeoURL and flags matching exit IPs as a potential leak.
func (e *Engine) CheckLeaks(ctx context.Context) LeakCheckResult {
	if ctx == nil {
		ctx = context.Background()
	}
	res := LeakCheckResult{
		CheckedAt: time.Now(),
	}
	if e == nil || e.closed.Load() {
		res.DirectProbe.Error = ErrEngineClosed.Error()
		res.ProxyProbe.Error = ErrEngineClosed.Error()
		return res
	}
	st := e.acquire()
	defer st.release()
	if st == nil {
		res.DirectProbe.Error = ErrEngineClosed.Error()
		res.ProxyProbe.Error = ErrEngineClosed.Error()
		return res
	}

	testURL := st.cfg.LatencyTest.URL
	geoURL := st.cfg.LatencyTest.GeoURL
	proxyName := st.cfg.DefaultOutbound
	if proxyName == "" || proxyName == "direct" || proxyName == "block" {
		for _, ob := range st.cfg.Outbounds {
			if ob.Name != "direct" && ob.Name != "block" && !strings.EqualFold(ob.Type, "direct") && !strings.EqualFold(ob.Type, "block") {
				proxyName = ob.Name
				break
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		res.DirectProbe = e.ProbeOutbound(ctx, "direct", testURL, geoURL)
	}()

	if proxyName != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res.ProxyProbe = e.ProbeOutbound(ctx, proxyName, testURL, geoURL)
		}()
	}
	wg.Wait()

	if ip, err := netip.ParseAddr(strings.TrimSpace(res.DirectProbe.ExitIP)); err == nil && ip.Is6() {
		res.IPv6Direct = true
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(res.ProxyProbe.ExitIP)); err == nil && ip.Is6() {
		res.IPv6Proxy = true
	}
	if res.DirectProbe.OK && res.ProxyProbe.OK &&
		res.DirectProbe.ExitIP != "" &&
		res.DirectProbe.ExitIP == res.ProxyProbe.ExitIP &&
		proxyName != "" && proxyName != "direct" {
		res.PotentialIPLeak = true
	}
	return res
}
