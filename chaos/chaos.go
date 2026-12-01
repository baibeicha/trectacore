// Package chaos provides fault-injection middleware for HTTP RoundTrippers and
// transport.Dialers, supporting latency jitter, connection/request drops,
// HTTP error injection, token-bucket rate limiting, and bandwidth throttling.
package chaos

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/baibeicha/trectacore/transport"
)

var (
	// ErrInjectedDrop is returned when a chaos rule drops a request or connection.
	ErrInjectedDrop = errors.New("chaos: dropped by fault injection")
	// ErrRateLimited is returned by Dialer when a rule's token-bucket rate limit is exceeded.
	ErrRateLimited = errors.New("chaos: rate limit exceeded")
)

type ctxKeySubject struct{}
type ctxKeyOutbound struct{}

// WithSubject attaches a caller subject identifier to ctx for rule matching.
func WithSubject(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, ctxKeySubject{}, subject)
}

// SubjectFromContext extracts the caller subject identifier from ctx.
func SubjectFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxKeySubject{}).(string)
	return v
}

// WithOutbound attaches a target outbound name to ctx for rule matching.
func WithOutbound(ctx context.Context, outbound string) context.Context {
	return context.WithValue(ctx, ctxKeyOutbound{}, outbound)
}

// OutboundFromContext extracts the target outbound name from ctx.
func OutboundFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxKeyOutbound{}).(string)
	return v
}

// Policy configures chaos fault-injection rules.
type Policy struct {
	Disabled bool   `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	Rules    []Rule `json:"rules,omitempty" yaml:"rules,omitempty"`
}

// Rule defines match predicates and fault-injection actions.
// All non-empty predicates must match for a rule to apply.
type Rule struct {
	Name string `json:"name,omitempty" yaml:"name,omitempty"`

	// Predicates
	Subjects     []string `json:"subjects,omitempty" yaml:"subjects,omitempty"`
	Host         string   `json:"host,omitempty" yaml:"host,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty" yaml:"domain_suffix,omitempty"`
	Ports        []uint16 `json:"ports,omitempty" yaml:"ports,omitempty"`
	Methods      []string `json:"methods,omitempty" yaml:"methods,omitempty"`
	Outbounds    []string `json:"outbounds,omitempty" yaml:"outbounds,omitempty"`

	// Actions
	LatencyMin   time.Duration `json:"latency_min,omitempty" yaml:"latency_min,omitempty"`
	LatencyMax   time.Duration `json:"latency_max,omitempty" yaml:"latency_max,omitempty"`
	DropRate     float64       `json:"drop_rate,omitempty" yaml:"drop_rate,omitempty"`
	ErrorRate    float64       `json:"error_rate,omitempty" yaml:"error_rate,omitempty"`
	StatusCodes  []int         `json:"status_codes,omitempty" yaml:"status_codes,omitempty"`
	RetryAfter   time.Duration `json:"retry_after,omitempty" yaml:"retry_after,omitempty"`
	RateLimitRPS float64       `json:"rate_limit_rps,omitempty" yaml:"rate_limit_rps,omitempty"`
	Burst        int           `json:"burst,omitempty" yaml:"burst,omitempty"`
	BandwidthBps int64         `json:"bandwidth_bps,omitempty" yaml:"bandwidth_bps,omitempty"`
}

type compiledRule struct {
	raw          Rule
	host         string
	domainSuffix []string
	methods      []string
	statusCodes  []int
	limiter      *tokenBucket
}

// Middleware applies a chaos Policy to http.RoundTrippers and transport.Dialers.
type Middleware struct {
	disabled bool
	rules    []*compiledRule
}

// NewMiddleware compiles policy into a thread-safe chaos Middleware.
func NewMiddleware(policy Policy) *Middleware {
	if policy.Disabled || len(policy.Rules) == 0 {
		return &Middleware{disabled: policy.Disabled}
	}

	compiled := make([]*compiledRule, len(policy.Rules))
	for i, r := range policy.Rules {
		codes := slices.Clone(r.StatusCodes)
		if len(codes) == 0 {
			codes = []int{http.StatusServiceUnavailable}
		}

		var limiter *tokenBucket
		if r.RateLimitRPS > 0 {
			burst := r.Burst
			if burst <= 0 {
				burst = 1
			}
			limiter = newTokenBucket(r.RateLimitRPS, float64(burst))
		}

		compiled[i] = &compiledRule{
			raw:          r,
			host:         normalizeHost(r.Host),
			domainSuffix: normalizeSuffixes(r.DomainSuffix),
			methods:      normalizeUpper(r.Methods),
			statusCodes:  codes,
			limiter:      limiter,
		}
	}

	return &Middleware{
		rules: compiled,
	}
}

// WrapRoundTripper wraps next with chaos fault injection.
func (m *Middleware) WrapRoundTripper(next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	if m == nil || m.disabled || len(m.rules) == 0 {
		return next
	}
	return &chaosRoundTripper{
		mw:   m,
		next: next,
	}
}

// WrapDialer wraps next with chaos fault injection and connection throttling.
func (m *Middleware) WrapDialer(next transport.Dialer) transport.Dialer {
	if m == nil || m.disabled || len(m.rules) == 0 {
		return next
	}
	return &chaosDialer{
		mw:   m,
		next: next,
	}
}

func (m *Middleware) match(subject, outbound, host string, port uint16, method string) *compiledRule {
	normHost := normalizeHost(host)
	normMethod := strings.ToUpper(strings.TrimSpace(method))

	for _, cr := range m.rules {
		r := cr.raw
		if len(r.Subjects) > 0 && !matchStringOrWildcard(subject, r.Subjects) {
			continue
		}
		if len(r.Outbounds) > 0 && !matchStringOrWildcard(outbound, r.Outbounds) {
			continue
		}
		if cr.host != "" && normHost != cr.host {
			continue
		}
		if len(cr.domainSuffix) > 0 && !matchAnySuffix(normHost, cr.domainSuffix) {
			continue
		}
		if len(r.Ports) > 0 && (port == 0 || !slices.Contains(r.Ports, port)) {
			continue
		}
		if len(cr.methods) > 0 && (normMethod == "" || !slices.Contains(cr.methods, normMethod)) {
			continue
		}
		return cr
	}
	return nil
}

type chaosRoundTripper struct {
	mw   *Middleware
	next http.RoundTripper
}

func (rt *chaosRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return rt.next.RoundTrip(req)
	}

	ctx := req.Context()
	host, port := extractHostPort(req.URL.Hostname(), req.URL.Port(), req.URL.Scheme)
	rule := rt.mw.match(
		SubjectFromContext(ctx),
		OutboundFromContext(ctx),
		host,
		port,
		req.Method,
	)
	if rule == nil {
		return rt.next.RoundTrip(req)
	}

	if rule.limiter != nil && !rule.limiter.allow(1) {
		return syntheticErrorResponse(req, http.StatusTooManyRequests, rule.raw.RetryAfter, "rate limit exceeded"), nil
	}

	if err := sleepJitter(ctx, rule.raw.LatencyMin, rule.raw.LatencyMax); err != nil {
		return nil, err
	}

	if shouldTrigger(rule.raw.DropRate) {
		return nil, ErrInjectedDrop
	}

	if shouldTrigger(rule.raw.ErrorRate) {
		code := rule.statusCodes[rand.IntN(len(rule.statusCodes))]
		return syntheticErrorResponse(req, code, rule.raw.RetryAfter, "injected chaos error"), nil
	}

	resp, err := rt.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	if rule.raw.BandwidthBps > 0 && resp != nil && resp.Body != nil {
		resp.Body = newThrottledReadCloser(resp.Body, rule.raw.BandwidthBps)
	}
	return resp, nil
}

type chaosDialer struct {
	mw   *Middleware
	next transport.Dialer
}

func (d *chaosDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port := splitHostPortNumeric(addr)
	rule := d.mw.match(
		SubjectFromContext(ctx),
		OutboundFromContext(ctx),
		host,
		port,
		"",
	)
	if rule == nil {
		return d.next.DialContext(ctx, network, addr)
	}

	if rule.limiter != nil && !rule.limiter.allow(1) {
		return nil, ErrRateLimited
	}

	if err := sleepJitter(ctx, rule.raw.LatencyMin, rule.raw.LatencyMax); err != nil {
		return nil, err
	}

	if shouldTrigger(rule.raw.DropRate) {
		return nil, ErrInjectedDrop
	}

	conn, err := d.next.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}

	if rule.raw.BandwidthBps > 0 {
		return newThrottledConn(conn, rule.raw.BandwidthBps), nil
	}
	return conn, nil
}

func sleepJitter(ctx context.Context, minDelay, maxDelay time.Duration) error {
	if minDelay < 0 {
		minDelay = 0
	}
	if maxDelay < minDelay {
		maxDelay = minDelay
	}
	if maxDelay <= 0 {
		return ctx.Err()
	}

	delay := minDelay
	if maxDelay > minDelay {
		span := int64(maxDelay - minDelay)
		delay += time.Duration(rand.Int64N(span + 1))
	}
	if delay <= 0 {
		return ctx.Err()
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func shouldTrigger(rate float64) bool {
	if rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	return rand.Float64() < rate
}

func syntheticErrorResponse(req *http.Request, code int, retryAfter time.Duration, msg string) *http.Response {
	hdr := make(http.Header)
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("X-Trecta-Chaos", "injected")
	if retryAfter > 0 {
		secs := int(math.Ceil(retryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		hdr.Set("Retry-After", strconv.Itoa(secs))
	}

	body := fmt.Sprintf("chaos: %d %s (%s)\n", code, http.StatusText(code), msg)
	return &http.Response{
		StatusCode:    code,
		Status:        fmt.Sprintf("%d %s", code, http.StatusText(code)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

// tokenBucket is a thread-safe pure-stdlib token bucket limiter.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rate, burst float64) *tokenBucket {
	if burst < 1 {
		burst = 1
	}
	return &tokenBucket{
		rate:   rate,
		burst:  burst,
		tokens: burst,
		last:   time.Now(),
	}
}

func (tb *tokenBucket) allow(n float64) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now()
	if elapsed := now.Sub(tb.last).Seconds(); elapsed > 0 {
		tb.tokens = min(tb.burst, tb.tokens+elapsed*tb.rate)
		tb.last = now
	}
	if tb.tokens >= n {
		tb.tokens -= n
		return true
	}
	return false
}

// reserve waits until n tokens are available or done is closed.
func (tb *tokenBucket) wait(n float64, done <-chan struct{}) error {
	for {
		tb.mu.Lock()
		now := time.Now()
		if elapsed := now.Sub(tb.last).Seconds(); elapsed > 0 {
			tb.tokens = min(tb.burst, tb.tokens+elapsed*tb.rate)
			tb.last = now
		}
		if tb.tokens >= n {
			tb.tokens -= n
			tb.mu.Unlock()
			return nil
		}
		deficit := n - tb.tokens
		waitDur := time.Duration(deficit / tb.rate * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		tb.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-done:
			timer.Stop()
			return net.ErrClosed
		case <-timer.C:
		}
	}
}

type throttledConn struct {
	net.Conn
	bps       int64
	chunkSize int
	readTB    *tokenBucket
	writeTB   *tokenBucket
	closeOnce sync.Once
	closed    chan struct{}
}

func newThrottledConn(conn net.Conn, bps int64) *throttledConn {
	chunk := max(int(bps/10), 1)
	if chunk > 32*1024 {
		chunk = 32 * 1024
	}
	burst := float64(max(bps/4, int64(chunk)))
	return &throttledConn{
		Conn:      conn,
		bps:       bps,
		chunkSize: chunk,
		readTB:    newTokenBucket(float64(bps), burst),
		writeTB:   newTokenBucket(float64(bps), burst),
		closed:    make(chan struct{}),
	}
}

func (c *throttledConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return c.Conn.Read(p)
	}
	limit := min(len(p), c.chunkSize)
	n, err := c.Conn.Read(p[:limit])
	if n > 0 {
		if waitErr := c.readTB.wait(float64(n), c.closed); waitErr != nil && err == nil {
			err = waitErr
		}
	}
	return n, err
}

func (c *throttledConn) Write(p []byte) (int, error) {
	total := 0
	for total < len(p) {
		end := min(total+c.chunkSize, len(p))
		chunk := p[total:end]
		if err := c.writeTB.wait(float64(len(chunk)), c.closed); err != nil {
			return total, err
		}
		n, err := c.Conn.Write(chunk)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (c *throttledConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
	})
	return c.Conn.Close()
}

type throttledReadCloser struct {
	rc        io.ReadCloser
	chunkSize int
	tb        *tokenBucket
	closeOnce sync.Once
	closed    chan struct{}
}

func newThrottledReadCloser(rc io.ReadCloser, bps int64) *throttledReadCloser {
	chunk := max(int(bps/10), 1)
	if chunk > 32*1024 {
		chunk = 32 * 1024
	}
	burst := float64(max(bps/4, int64(chunk)))
	return &throttledReadCloser{
		rc:        rc,
		chunkSize: chunk,
		tb:        newTokenBucket(float64(bps), burst),
		closed:    make(chan struct{}),
	}
}

func (t *throttledReadCloser) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return t.rc.Read(p)
	}
	limit := min(len(p), t.chunkSize)
	n, err := t.rc.Read(p[:limit])
	if n > 0 {
		_ = t.tb.wait(float64(n), t.closed)
	}
	return n, err
}

func (t *throttledReadCloser) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
	})
	return t.rc.Close()
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

func normalizeSuffixes(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = normalizeHost(strings.TrimPrefix(s, "*"))
		s = strings.TrimPrefix(s, ".")
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func normalizeUpper(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToUpper(strings.TrimSpace(s))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func matchStringOrWildcard(val string, allowed []string) bool {
	for _, a := range allowed {
		if a == "*" || a == val {
			return true
		}
	}
	return false
}

func matchAnySuffix(host string, suffixes []string) bool {
	if host == "" {
		return false
	}
	for _, suf := range suffixes {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	return false
}

func extractHostPort(hostname, portStr, scheme string) (string, uint16) {
	if portStr != "" {
		if p, err := strconv.ParseUint(portStr, 10, 16); err == nil {
			return hostname, uint16(p)
		}
	}
	switch strings.ToLower(scheme) {
	case "https", "wss":
		return hostname, 443
	case "http", "ws":
		return hostname, 80
	default:
		return hostname, 0
	}
}

func splitHostPortNumeric(addr string) (string, uint16) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, 0
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return host, 0
	}
	return host, uint16(p)
}
