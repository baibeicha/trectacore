package trectacore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	st := e.state.Load()
	if st == nil {
		res.Error = ErrEngineClosed.Error()
		return res
	}

	if outboundName == "" {
		outboundName = st.cfg.DefaultOutbound
		res.Outbound = outboundName
	}
	if obCfg, ok := st.outboundCfgs[outboundName]; ok {
		res.Type = obCfg.Type
	} else if outboundName == "block" {
		res.Type = "block"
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

	timeout := st.cfg.LatencyTest.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, addr)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, testURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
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
		res.Error = err.Error()
		return res
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()

	if resp.StatusCode >= http.StatusBadRequest {
		res.Error = fmt.Sprintf("http status %d", resp.StatusCode)
		return res
	}

	res.OK = true
	res.LatencyMS = max(int64(1), rtt.Milliseconds())

	if geoURL != "" {
		geoClient := &http.Client{Transport: tr}
		fetchProbeGeo(probeCtx, geoClient, geoURL, &res)
	}
	return res
}

// BenchmarkOutbounds probes all configured non-"block" outbounds concurrently
// with bounded parallelism and returns results in configuration order.
func (e *Engine) BenchmarkOutbounds(ctx context.Context, testURL string) []ProbeResult {
	if e == nil || e.closed.Load() {
		return nil
	}
	st := e.state.Load()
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
		in := buildRouterInput(ctx, pipeline.Subject{}, "http", "tcp", host, port, http.MethodGet, testURL, path, nil, "")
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
