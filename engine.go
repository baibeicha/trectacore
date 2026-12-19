package trectacore

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/baibeicha/trectacore/chaos"
	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/geo"
	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/mitm"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/pool"
	"github.com/baibeicha/trectacore/router"
	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/chain"
	"github.com/baibeicha/trectacore/transport/httpproxy"
	"github.com/baibeicha/trectacore/transport/socks5"
	"github.com/baibeicha/trectacore/vcr"
)

var (
	// ErrEngineClosed is returned when operations are attempted after Shutdown.
	ErrEngineClosed = errors.New("trectacore: engine is closed")
	// ErrOutboundBlocked is returned when a route or policy resolves to "block".
	ErrOutboundBlocked = errors.New("trectacore: request blocked by policy")
	// ErrUDPUnsupported is returned when an outbound does not relay raw UDP packets.
	ErrUDPUnsupported = errors.New("trectacore: outbound transport does not support UDP")
)

type ctxKeySubject struct{}

// WithContextSubject attaches caller Subject metadata to ctx for in-process
// RoundTripper and Dialer calls.
func WithContextSubject(ctx context.Context, subj pipeline.Subject) context.Context {
	return context.WithValue(ctx, ctxKeySubject{}, subj)
}

// SubjectFromContext extracts caller Subject metadata from ctx if present.
func SubjectFromContext(ctx context.Context) (pipeline.Subject, bool) {
	if ctx == nil {
		return pipeline.Subject{}, false
	}
	subj, ok := ctx.Value(ctxKeySubject{}).(pipeline.Subject)
	return subj, ok
}

// Option configures Engine initialization.
type Option func(*Engine)

// WithTransportRegistry overrides the default transport registry used to build outbounds.
func WithTransportRegistry(reg *transport.Registry) Option {
	return func(e *Engine) {
		if reg != nil {
			e.registry = reg
		}
	}
}

// WithInboundRegistry overrides the default inbound registry used to build listeners.
func WithInboundRegistry(reg *inbound.Registry) Option {
	return func(e *Engine) {
		if reg != nil {
			e.inboundRegistry = reg
		}
	}
}

// WithVCRStore injects an external vcr.Store (e.g. SQLiteStore) into Engine.
func WithVCRStore(store vcr.Store) Option {
	return func(e *Engine) {
		if store != nil {
			e.vcrStore = store
		}
	}
}

// WithMITMCA injects an in-memory Root CA for MITM TLS interception.
func WithMITMCA(ca *mitm.CA) Option {
	return func(e *Engine) {
		if ca != nil {
			e.mitmCA = ca
		}
	}
}

// WithMITMConfig injects a base mitm.Config for MITM TLS interception.
// Fields such as WrapRequestBody, WrapResponseBody, CheckRequest, IdleTimeout,
// EnableHTTP2, OnExchange, and CA are applied when MITM is enabled.
func WithMITMConfig(cfg mitm.Config) Option {
	return func(e *Engine) {
		cp := cfg
		e.mitmConfig = &cp
		if cfg.CA != nil && e.mitmCA == nil {
			e.mitmCA = cfg.CA
		}
	}
}

// WithGeoMatcher injects a custom geo.Matcher for GeoIP and GeoSite routing.
func WithGeoMatcher(m geo.Matcher) Option {
	return func(e *Engine) {
		if m != nil {
			e.geoMatcher = m
		}
	}
}

// ProcessLookupFunc resolves local socket endpoints to owning OS process metadata.
type ProcessLookupFunc func(remote, local netip.AddrPort, network string) (router.ProcessInfo, bool)

// WithProcessLookup configures a process attribution lookup function for local connections.
func WithProcessLookup(fn ProcessLookupFunc) Option {
	return func(e *Engine) {
		if fn != nil {
			e.processLookup = fn
		}
	}
}

// TargetPolicyEnforcer enforces per-subject target access control and egress IP selection.
type TargetPolicyEnforcer interface {
	CheckTarget(ctx context.Context, subj pipeline.Subject, network, host string, port uint16) error
	ResolveEgressIP(ctx context.Context, subj pipeline.Subject) (netip.Addr, bool)
}

// WithPolicyEnforcer injects a TargetPolicyEnforcer into Engine.
func WithPolicyEnforcer(enforcer TargetPolicyEnforcer) Option {
	return func(e *Engine) {
		if enforcer != nil {
			e.policyEnforcer = enforcer
		}
	}
}

// DialOption configures a Dialer created from Engine.
type DialOption func(*Dialer)

// WithDialSubject sets a default Subject for all connections dialed by this Dialer
// when no Subject is attached to the request context.
func WithDialSubject(subj pipeline.Subject) DialOption {
	return func(d *Dialer) {
		d.defaultSubject = subj
	}
}

// ClientOption configures an http.RoundTripper created from Engine.
type ClientOption func(*roundTripper)

// WithClientSubject sets a default Subject for all HTTP requests sent through this RoundTripper.
func WithClientSubject(subj pipeline.Subject) ClientOption {
	return func(rt *roundTripper) {
		rt.defaultSubject = subj
	}
}

// OutboundStats holds lock-free per-outbound traffic counters.
type OutboundStats struct {
	Requests uint64 `json:"requests"`
	Active   int64  `json:"active"`
	Errors   uint64 `json:"errors"`
}

// SubjectTrafficStats holds lock-free per-subject traffic counters.
type SubjectTrafficStats struct {
	BytesIn  int64 `json:"bytes_in"`
	BytesOut int64 `json:"bytes_out"`
	Requests int64 `json:"requests"`
	Active   int64 `json:"active"`
}

type subjectCounter struct {
	bytesIn  atomic.Int64
	bytesOut atomic.Int64
	requests atomic.Int64
	active   atomic.Int64
}

// StatsSnapshot provides lock-free runtime counters from Engine.
type StatsSnapshot struct {
	BytesIn         int64                    `json:"bytes_in"`
	BytesOut        int64                    `json:"bytes_out"`
	DroppedEvents   uint64                   `json:"dropped_events"`
	ActiveConns     int64                    `json:"active_conns"`
	TotalRequests   int64                    `json:"total_requests"`
	BlockedRequests int64                    `json:"blocked_requests"`
	ReloadCount     int64                    `json:"reload_count"`
	RecentEvents    int                      `json:"recent_events"`
	Outbounds       map[string]OutboundStats `json:"outbounds,omitempty"`
}

// RouteExplanation describes how Engine would authorize and route a request
// without opening an upstream connection.
type RouteExplanation struct {
	Outcome          string           `json:"outcome"`
	ExecutionError   string           `json:"execution_error,omitempty"`
	Mode             string           `json:"mode"`
	Allowed          bool             `json:"allowed"`
	DeniedReason     string           `json:"denied_reason,omitempty"`
	MatchedRuleIndex int              `json:"matched_rule_index"`
	MatchedRuleGroup string           `json:"matched_rule_group,omitempty"`
	MatchedSource    string           `json:"matched_source"`
	TargetOutbound   string           `json:"target_outbound"`
	DestIP           string           `json:"dest_ip,omitempty"`
	ResolvedLeader   string           `json:"resolved_leader,omitempty"`
	GraphHops        []string         `json:"graph_hops,omitempty"`
	PoolStatus       *pool.PoolStatus `json:"pool_status,omitempty"`
}

type outboundCounter struct {
	requests atomic.Uint64
	active   atomic.Int64
	errors   atomic.Uint64
}

const maxDynamicHTTPClients = 256

type runtimeState struct {
	refs            atomic.Int64
	selection       atomic.Uint64
	cfg             *Config
	mode            string
	guard           *ssrf.Guard
	resolver        dns.Resolver
	geoMatcher      geo.Matcher
	needsDestIP     bool
	router          *router.Router
	ruleGroups      []string
	outbounds       map[string]transport.Dialer
	rawOutbounds    map[string]transport.Dialer
	outboundCfgs    map[string]OutboundConfig
	pools           map[string]*pool.Pool
	graphs          map[string]*router.Graph
	validOutbounds  map[string]struct{}
	httpClientsMu   sync.RWMutex
	httpClients     map[string]*http.Transport
	dynamicHTTPKeys []string
	closers         []io.Closer
	closeOnce       sync.Once
	chaos           *chaos.Middleware
	vcrMode         vcr.Mode
	vcrStore        vcr.Store
	ownsVCRStore    bool
	mitm            *mitm.Interceptor
}

func (s *runtimeState) closeIdleTransports() {
	s.httpClientsMu.RLock()
	for _, tr := range s.httpClients {
		tr.CloseIdleConnections()
	}
	s.httpClientsMu.RUnlock()
}

func (s *runtimeState) closeOutbounds() {
	s.closeOnce.Do(func() {
		for i := len(s.closers) - 1; i >= 0; i-- {
			_ = s.closers[i].Close()
		}
	})
}

func (s *runtimeState) getOrCreateTransport(key string, dialer transport.Dialer) *http.Transport {
	s.httpClientsMu.RLock()
	tr, ok := s.httpClients[key]
	s.httpClientsMu.RUnlock()
	if ok {
		return tr
	}

	s.httpClientsMu.Lock()
	defer s.httpClientsMu.Unlock()
	if tr, ok := s.httpClients[key]; ok {
		return tr
	}

	if len(s.dynamicHTTPKeys) >= maxDynamicHTTPClients {
		oldest := s.dynamicHTTPKeys[0]
		s.dynamicHTTPKeys = s.dynamicHTTPKeys[1:]
		if oldTr, exists := s.httpClients[oldest]; exists {
			delete(s.httpClients, oldest)
			oldTr.CloseIdleConnections()
		}
	}

	tr = newOutboundHTTPTransport(dialer, s.cfg.IdleTimeout)
	s.httpClients[key] = tr
	s.dynamicHTTPKeys = append(s.dynamicHTTPKeys, key)
	return tr
}

type captureRing struct {
	mu    sync.RWMutex
	items []mitm.Exchange
	cap   int
	head  int
}

func newCaptureRing(capacity int) *captureRing {
	if capacity <= 0 {
		capacity = 200
	}
	return &captureRing{cap: capacity}
}

func (cr *captureRing) push(ex mitm.Exchange) {
	if cr.cap <= 0 {
		return
	}
	cr.mu.Lock()
	if len(cr.items) < cr.cap {
		cr.items = append(cr.items, ex)
	} else {
		cr.items[cr.head] = ex
		cr.head = (cr.head + 1) % cr.cap
	}
	cr.mu.Unlock()
}

func (cr *captureRing) list(limit int) []mitm.Exchange {
	cr.mu.RLock()
	defer cr.mu.RUnlock()
	total := len(cr.items)
	if total == 0 {
		return nil
	}
	start := 0
	if total == cr.cap {
		start = cr.head
	}
	if limit > 0 && limit < total {
		start = (start + (total - limit)) % total
		total = limit
	}
	out := make([]mitm.Exchange, total)
	for i := range total {
		out[i] = cr.items[(start+i)%len(cr.items)]
	}
	return out
}

func (cr *captureRing) find(id string) (mitm.Exchange, bool) {
	cr.mu.RLock()
	defer cr.mu.RUnlock()
	total := len(cr.items)
	if total == 0 {
		return mitm.Exchange{}, false
	}
	newestEnd := total
	if total == cr.cap {
		newestEnd = cr.head
	}
	for off := 1; off <= total; off++ {
		idx := (newestEnd - off + total) % total
		if cr.items[idx].ID == id {
			return cr.items[idx], true
		}
	}
	return mitm.Exchange{}, false
}

type managedListener struct {
	cfg      ListenerConfig
	ln       net.Listener
	srv      inbound.ListenerServer
	stopping atomic.Bool
}

type activeListenerEntry struct {
	name    string
	typ     string
	ln      net.Listener
	srv     inbound.ListenerServer
	managed *managedListener
}

// Engine is the central trectacore runtime supporting in-process microservice
// clients, embedded proxy servers, atomic config hot-reload, and live telemetry.
type Engine struct {
	publishMu         sync.RWMutex
	bytesIn, bytesOut atomic.Int64
	registry          *transport.Registry
	inboundRegistry   *inbound.Registry
	vcrStore          vcr.Store
	mitmCA            *mitm.CA
	mitmConfig        *mitm.Config
	geoMatcher        geo.Matcher
	processLookup     ProcessLookupFunc
	policyEnforcer    TargetPolicyEnforcer
	state             atomic.Pointer[runtimeState]
	ring              *pipeline.RingBuffer
	captures          *captureRing
	hub               *pipeline.EventHub
	tunnels           *inbound.TunnelRegistry

	activeConns   atomic.Int64
	totalReqs     atomic.Int64
	blockedReqs   atomic.Int64
	reloadCount   atomic.Int64
	reqSeq        atomic.Uint64
	bypassIfIdx   atomic.Uint32
	mode          atomic.Value // string (ModeRule | ModeGlobal | ModeDirect)
	outboundStats sync.Map     // map[string]*outboundCounter
	subjectStats  sync.Map     // map[string]*subjectCounter

	closed           atomic.Bool
	reloadMu         sync.Mutex
	mu               sync.Mutex
	activeListeners  []*activeListenerEntry
	managedListeners []*managedListener
	listenActive     bool
	listenErrCh      chan error
	listenCancel     context.CancelFunc
	wg               sync.WaitGroup
	drainWG          sync.WaitGroup
	managedWG        sync.WaitGroup
}

// CoreRegistry returns a transport.Registry pre-populated with the core
// built-in "direct", "block", "http", "https", and "socks5" transports.
func CoreRegistry() *transport.Registry {
	reg := transport.NewRegistry()
	httpproxy.Register(reg)
	socks5.Register(reg)
	return reg
}

// CoreInboundRegistry returns an inbound.Registry pre-populated with the core
// built-in "mixed", "http", "https-proxy", and "https" listener factories.
func CoreInboundRegistry() *inbound.Registry {
	return inbound.NewRegistry()
}

// DefaultRegistry delegates to CoreRegistry for the core transport set.
// Use presets.DefaultRegistry for the full DPI transport set.
func DefaultRegistry() *transport.Registry {
	return CoreRegistry()
}

// DefaultInboundRegistry delegates to CoreInboundRegistry for the core listener set.
// Use presets.DefaultInboundRegistry for the full listener set.
func DefaultInboundRegistry() *inbound.Registry {
	return CoreInboundRegistry()
}

// New validates cfg and constructs a ready-to-use Engine.
func New(cfg *Config, opts ...Option) (*Engine, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	e := &Engine{
		registry:        CoreRegistry(),
		inboundRegistry: CoreInboundRegistry(),
		ring:            pipeline.NewRingBuffer(cfg.RingBufferSize),
		captures:        newCaptureRing(cfg.RingBufferSize),
		hub:             pipeline.NewEventHub(),
		tunnels:         inbound.NewTunnelRegistry(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}

	st, err := buildRuntimeState(cfg, e.registry, e.vcrStore, e.mitmCA, e.mitmConfig, e.geoMatcher, e.captures.push, e.dialerControl)
	if err != nil {
		e.hub.Close()
		return nil, err
	}
	e.mode.Store(st.mode)
	e.state.Store(st)
	return e, nil
}

// Mode returns the current global routing mode ("rule", "global", or "direct").
func (e *Engine) Mode() string {
	if e == nil {
		return ModeRule
	}
	if v := e.mode.Load(); v != nil {
		if m, ok := v.(string); ok && m != "" {
			return m
		}
	}
	if st := e.state.Load(); st != nil && st.mode != "" {
		return st.mode
	}
	return ModeRule
}

// SetMode validates and atomically switches the active routing mode at runtime.
func (e *Engine) SetMode(mode string) error {
	if e == nil || e.closed.Load() {
		return ErrEngineClosed
	}
	norm, err := NormalizeMode(mode)
	if err != nil {
		return err
	}
	e.mode.Store(norm)
	return nil
}

// SetGroupSelected switches the selected member of a proxy group/pool at runtime.
func (e *Engine) SetGroupSelected(groupName, memberName string) error {
	if e == nil || e.closed.Load() {
		return ErrEngineClosed
	}
	st := e.state.Load()
	if st == nil {
		return ErrEngineClosed
	}
	p, ok := st.pools[groupName]
	if !ok {
		return fmt.Errorf("trectacore: group %q not found", groupName)
	}
	if p.Status().Selected == memberName && memberName != "" {
		return nil
	}
	if !p.SetSelected(memberName) {
		return fmt.Errorf("trectacore: member %q not found in group %q", memberName, groupName)
	}
	st.selection.Add(1)
	st.closeIdleTransports()
	return nil
}

// GroupStatuses returns a thread-safe snapshot of all configured proxy groups/pools.
func (e *Engine) GroupStatuses() map[string]pool.PoolStatus {
	if e == nil || e.closed.Load() {
		return nil
	}
	st := e.state.Load()
	if st == nil {
		return nil
	}
	out := make(map[string]pool.PoolStatus, len(st.pools))
	for name, p := range st.pools {
		out[name] = p.Status()
	}
	return out
}

// ExplainRoute evaluates authorization and routing for in without dialing.
func (e *Engine) ExplainRoute(in router.Input) RouteExplanation {
	exp := RouteExplanation{MatchedRuleIndex: -1, Outcome: "denied"}
	if e == nil {
		exp.DeniedReason = ErrEngineClosed.Error()
		return exp
	}
	st := e.acquire()
	defer st.release()
	if st == nil {
		exp.DeniedReason = ErrEngineClosed.Error()
		return exp
	}
	_, _, _, err := e.decide(context.Background(), st, in, &exp)
	if !exp.Allowed {
		return exp
	}
	exp.Outcome = "routed"
	if err != nil {
		exp.ExecutionError = err.Error()
		exp.Outcome = "error"
		if errors.Is(err, ErrOutboundBlocked) {
			exp.Outcome = "blocked"
		}
	}
	if p, ok := st.pools[exp.TargetOutbound]; ok {
		ps := p.Status()
		exp.PoolStatus = &ps
		exp.ResolvedLeader = ps.Leader
	}
	return exp
}

// SetGeoMatcher attaches or replaces the custom geo.Matcher used on future reloads.
func (e *Engine) SetGeoMatcher(m geo.Matcher) {
	e.mu.Lock()
	e.geoMatcher = m
	e.mu.Unlock()
}

// GeoMatcher returns the active geo.Matcher configured on Engine.
func (e *Engine) GeoMatcher() geo.Matcher {
	st := e.state.Load()
	if st == nil {
		return nil
	}
	return st.geoMatcher
}

// GeoStats returns statistics from the active GeoIP/GeoSite database if supported.
func (e *Engine) GeoStats() (geo.Stats, bool) {
	st := e.state.Load()
	if st == nil || st.geoMatcher == nil {
		return geo.Stats{}, false
	}
	if sp, ok := st.geoMatcher.(interface{ Stats() geo.Stats }); ok {
		return sp.Stats(), true
	}
	return geo.Stats{}, false
}

// SetVCRStore attaches or replaces the external VCR store used on future reloads.
func (e *Engine) SetVCRStore(store vcr.Store) {
	e.mu.Lock()
	e.vcrStore = store
	e.mu.Unlock()
}

// SetMITMCA attaches or replaces the Root CA used when MITM is enabled on reload.
func (e *Engine) SetMITMCA(ca *mitm.CA) {
	e.mu.Lock()
	e.mitmCA = ca
	e.mu.Unlock()
}

// Reload validates cfg and atomically swaps the active router, SSRF guard, and outbounds
// without interrupting in-flight requests or connections. When ListenAndServe is active,
// Reload also hot-reloads managed listeners in-place without dropping unchanged listeners.
func (e *Engine) Reload(cfg *Config) error {
	if e.closed.Load() {
		return ErrEngineClosed
	}
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	if e.closed.Load() {
		return ErrEngineClosed
	}

	e.mu.Lock()
	vcrStore := e.vcrStore
	mitmCA := e.mitmCA
	mitmConfig := e.mitmConfig
	geoMatcher := e.geoMatcher
	listenActive := e.listenActive
	e.mu.Unlock()

	st, err := buildRuntimeState(cfg, e.registry, vcrStore, mitmCA, mitmConfig, geoMatcher, e.captures.push, e.dialerControl)
	if err != nil {
		return err
	}

	e.publishMu.Lock()
	defer e.publishMu.Unlock()
	if e.closed.Load() {
		st.dispose()
		return ErrEngineClosed
	}
	if listenActive {
		if err := e.reconcileListeners(st.cfg.Listeners, st.guard); err != nil {
			st.closeIdleTransports()
			st.closeOutbounds()
			if st.ownsVCRStore && st.vcrStore != nil {
				_ = st.vcrStore.Close()
			}
			return err
		}
	}

	if cfg.Mode != "" {
		e.mode.Store(st.mode)
	}
	prev := e.state.Swap(st)
	e.ring.Resize(st.cfg.RingBufferSize)
	e.reloadCount.Add(1)
	if prev != nil {
		prev.release()
	}
	return nil
}

// refs counts borrowers. Retirement drops the implicit owner, so -1 means
// retired with no borrowers. Publication excludes acquiring a retired state.
func (s *runtimeState) release() {
	if s != nil && s.refs.Add(-1) == -1 {
		s.dispose()
	}
}
func (s *runtimeState) dispose() {
	s.closeIdleTransports()
	s.closeOutbounds()
	if s.ownsVCRStore && s.vcrStore != nil {
		_ = s.vcrStore.Close()
	}
}
func (e *Engine) acquire() *runtimeState {
	e.publishMu.RLock()
	defer e.publishMu.RUnlock()
	if e.closed.Load() {
		return nil
	}
	st := e.state.Load()
	if st != nil {
		st.refs.Add(1)
	}
	return st
}

// Shutdown closes active proxy listeners and waits for active proxy connections
// to drain until ctx expires.
func (e *Engine) Shutdown(ctx context.Context) error {
	e.publishMu.Lock()
	first := e.closed.CompareAndSwap(false, true)
	e.publishMu.Unlock()
	if !first {
		return nil
	}

	e.mu.Lock()
	entries := append([]*activeListenerEntry(nil), e.activeListeners...)
	e.activeListeners = nil
	e.managedListeners = nil
	e.listenActive = false
	cancel := e.listenCancel
	e.listenCancel = nil
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	drainCtx := ctx
	var cancelDrain context.CancelFunc
	if drainCtx == nil || drainCtx.Done() == nil {
		drainCtx, cancelDrain = context.WithTimeout(context.Background(), 0)
		defer cancelDrain()
	}

	var errs []error
	drainErrCh := make(chan error, 1)
	if e.tunnels != nil {
		go func() {
			drainErrCh <- e.tunnels.Drain(drainCtx)
		}()
	} else {
		drainErrCh <- nil
	}

	for _, entry := range entries {
		if entry.managed != nil {
			entry.managed.stopping.Store(true)
		}
		if entry.srv != nil {
			if err := entry.srv.Shutdown(ctx); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		}
		if entry.ln != nil {
			if err := entry.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
	}

	if drainErr := <-drainErrCh; drainErr != nil {
		errs = append(errs, drainErr)
	}

	done := make(chan struct{})
	go func() {
		e.wg.Wait()
		e.drainWG.Wait()
		e.managedWG.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		errs = append(errs, ctx.Err())
	}

	e.state.Load().release()
	e.hub.Close()

	return errors.Join(errs...)
}

// TunnelRegistry returns the Engine's active tunnel registry.
func (e *Engine) TunnelRegistry() *inbound.TunnelRegistry {
	if e == nil {
		return nil
	}
	return e.tunnels
}

// RevokeTenant immediately closes active tunnels matching tenantID and/or host.
func (e *Engine) RevokeTenant(tenantID, host string) int {
	if e == nil || e.tunnels == nil {
		return 0
	}
	return e.tunnels.RevokeTenant(tenantID, host)
}

// Dialer returns a net.Dialer-compatible dialer enforced by the Engine's policies and routes.
func (e *Engine) Dialer(opts ...DialOption) *Dialer {
	d := &Dialer{engine: e}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

// RoundTripper returns an http.RoundTripper enforced by the Engine's policies,
// SSRF guard, and outbound pools.
func (e *Engine) RoundTripper(opts ...ClientOption) http.RoundTripper {
	rt := &roundTripper{engine: e}
	for _, opt := range opts {
		if opt != nil {
			opt(rt)
		}
	}
	return rt
}

// ListenerAddrs returns the addresses of all currently bound listeners.
func (e *Engine) ListenerAddrs() []string {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	addrs := make([]string, 0, len(e.activeListeners))
	for _, entry := range e.activeListeners {
		if entry != nil && entry.ln != nil && entry.ln.Addr() != nil {
			addrs = append(addrs, entry.ln.Addr().String())
		}
	}
	return addrs
}

// ListenAndServe starts all configured inbound listeners and blocks until
// ctx is canceled, Shutdown is called, or a listener fails unexpectedly.
func (e *Engine) ListenAndServe(ctx context.Context) error {
	if e.closed.Load() {
		return ErrEngineClosed
	}

	e.reloadMu.Lock()
	if e.closed.Load() {
		e.reloadMu.Unlock()
		return ErrEngineClosed
	}
	st := e.state.Load()
	if st == nil || len(st.cfg.Listeners) == 0 {
		e.reloadMu.Unlock()
		return errors.New("trectacore: no listeners configured")
	}

	e.mu.Lock()
	if e.listenActive {
		e.mu.Unlock()
		e.reloadMu.Unlock()
		return errors.New("trectacore: ListenAndServe already running")
	}
	listenCtx, listenCancel := context.WithCancel(ctx)
	errCh := make(chan error, 16)
	e.listenActive = true
	e.listenErrCh = errCh
	e.listenCancel = listenCancel
	e.mu.Unlock()

	if err := e.reconcileListeners(st.cfg.Listeners, st.guard); err != nil {
		e.reloadMu.Unlock()
		_ = e.Shutdown(context.Background())
		return err
	}
	e.reloadMu.Unlock()

	select {
	case <-listenCtx.Done():
		_ = e.Shutdown(context.Background())
		e.managedWG.Wait()
		return nil
	case err := <-errCh:
		_ = e.Shutdown(context.Background())
		e.managedWG.Wait()
		return err
	}
}

func (e *Engine) buildInboundServer(cfg ListenerConfig, guard *ssrf.Guard) (inbound.ListenerServer, error) {
	reg := e.inboundRegistry
	if reg == nil {
		reg = CoreInboundRegistry()
	}
	if cfg.Egress == nil {
		if st := e.state.Load(); st != nil && st.cfg != nil && st.cfg.Egress != nil {
			cfg.Egress = st.cfg.Egress
		}
	}
	return reg.Build(InboundSpec(cfg, e, guard))
}

func (e *Engine) removeActiveListener(target *activeListenerEntry) {
	if target == nil {
		return
	}
	e.mu.Lock()
	for i, entry := range e.activeListeners {
		if entry == target {
			e.activeListeners = append(e.activeListeners[:i], e.activeListeners[i+1:]...)
			break
		}
	}
	e.mu.Unlock()
}

func (e *Engine) launchManagedListener(ml *managedListener, errCh chan error) {
	entry := &activeListenerEntry{
		name:    ml.cfg.Name,
		typ:     ml.cfg.Type,
		ln:      ml.ln,
		srv:     ml.srv,
		managed: ml,
	}
	e.mu.Lock()
	if e.closed.Load() {
		e.mu.Unlock()
		_ = ml.ln.Close()
		return
	}
	e.activeListeners = append(e.activeListeners, entry)
	e.mu.Unlock()

	e.managedWG.Add(1)
	go func() {
		defer e.managedWG.Done()
		defer e.removeActiveListener(entry)
		err := ml.srv.Serve(ml.ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) && !ml.stopping.Load() && !e.closed.Load() {
			if errCh != nil {
				select {
				case errCh <- err:
				default:
				}
			}
		}
	}()
}

func (e *Engine) reconcileListeners(newCfgs []ListenerConfig, guard *ssrf.Guard) error {
	e.mu.Lock()
	if e.closed.Load() || !e.listenActive {
		e.mu.Unlock()
		return nil
	}
	oldManaged := append([]*managedListener(nil), e.managedListeners...)
	errCh := e.listenErrCh
	e.mu.Unlock()

	matchedOld := make([]bool, len(oldManaged))
	kept := make([]*managedListener, len(newCfgs))
	for i, ncfg := range newCfgs {
		for j, oml := range oldManaged {
			if !matchedOld[j] && oml.cfg.Listen == ncfg.Listen && reflect.DeepEqual(oml.cfg, ncfg) {
				matchedOld[j] = true
				kept[i] = oml
				break
			}
		}
	}

	builtServers := make([]inbound.ListenerServer, len(newCfgs))
	for i, ncfg := range newCfgs {
		if kept[i] != nil {
			continue
		}
		srv, err := e.buildInboundServer(ncfg, guard)
		if err != nil {
			return fmt.Errorf("trectacore: build listener %s (%s): %w", ncfg.Listen, ncfg.Type, err)
		}
		builtServers[i] = srv
	}

	var toRemove []*managedListener
	releasingAddrs := make(map[string]int)
	for j, oml := range oldManaged {
		if !matchedOld[j] {
			toRemove = append(toRemove, oml)
			releasingAddrs[oml.cfg.Listen]++
		}
	}

	// Pre-bind listeners for brand-new addresses before disrupting existing listeners.
	boundListeners := make([]net.Listener, len(newCfgs))
	closeUnlaunched := func() {
		for _, ln := range boundListeners {
			if ln != nil {
				_ = ln.Close()
			}
		}
	}

	for i, ncfg := range newCfgs {
		if kept[i] != nil || releasingAddrs[ncfg.Listen] > 0 {
			continue
		}
		ln, err := net.Listen("tcp", ncfg.Listen)
		if err != nil {
			closeUnlaunched()
			return fmt.Errorf("trectacore: listen %s: %w", ncfg.Listen, err)
		}
		boundListeners[i] = ln
	}

	// Gracefully shut down removed or changed listeners.
	if len(toRemove) > 0 {
		removeSet := make(map[*managedListener]struct{}, len(toRemove))
		for _, oml := range toRemove {
			removeSet[oml] = struct{}{}
		}
		e.mu.Lock()
		filtered := e.activeListeners[:0]
		for _, entry := range e.activeListeners {
			if entry.managed != nil {
				if _, removed := removeSet[entry.managed]; removed {
					continue
				}
			}
			filtered = append(filtered, entry)
		}
		e.activeListeners = filtered
		e.mu.Unlock()

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		for _, oml := range toRemove {
			oml.stopping.Store(true)
			if oml.srv != nil {
				_ = oml.srv.Shutdown(shutdownCtx)
			}
			if oml.ln != nil {
				_ = oml.ln.Close()
			}
		}
		cancel()
	}

	// Bind listeners that replaced an old listener on the same Listen address.
	for i, ncfg := range newCfgs {
		if kept[i] != nil || boundListeners[i] != nil {
			continue
		}
		ln, err := net.Listen("tcp", ncfg.Listen)
		if err != nil {
			closeUnlaunched()
			// Update managedListeners to reflect only the still-running kept listeners.
			var surviving []*managedListener
			for _, kl := range kept {
				if kl != nil {
					surviving = append(surviving, kl)
				}
			}
			e.mu.Lock()
			e.managedListeners = surviving
			e.mu.Unlock()
			return fmt.Errorf("trectacore: listen %s: %w", ncfg.Listen, err)
		}
		boundListeners[i] = ln
	}

	nextManaged := make([]*managedListener, len(newCfgs))
	var toLaunch []*managedListener
	for i, ncfg := range newCfgs {
		if kept[i] != nil {
			nextManaged[i] = kept[i]
			continue
		}
		ml := &managedListener{
			cfg: ncfg,
			ln:  boundListeners[i],
			srv: builtServers[i],
		}
		nextManaged[i] = ml
		toLaunch = append(toLaunch, ml)
	}

	e.mu.Lock()
	if e.closed.Load() {
		e.mu.Unlock()
		closeUnlaunched()
		return ErrEngineClosed
	}
	e.managedListeners = nextManaged
	e.mu.Unlock()

	for _, ml := range toLaunch {
		e.launchManagedListener(ml, errCh)
	}
	return nil
}

// Serve accepts proxy connections on ln using the one-port Mixed protocol
// multiplexer (HTTP/1.1, HTTP CONNECT, H2C, SOCKS4/4a, SOCKS5) until ln is
// closed or Shutdown is called.
func (e *Engine) Serve(ln net.Listener) error {
	if e.closed.Load() {
		return ErrEngineClosed
	}

	var guard *ssrf.Guard
	if st := e.state.Load(); st != nil {
		guard = st.guard
	}

	var srv inbound.ListenerServer
	if e.inboundRegistry != nil {
		built, err := e.inboundRegistry.Build(InboundSpec(ListenerConfig{Type: "mixed"}, e, guard))
		if err != nil {
			return err
		}
		srv = built
	} else {
		srv = inbound.NewMixed(e)
	}

	entry := &activeListenerEntry{typ: "mixed", ln: ln, srv: srv}
	e.mu.Lock()
	if e.closed.Load() {
		e.mu.Unlock()
		return ErrEngineClosed
	}
	e.activeListeners = append(e.activeListeners, entry)
	e.mu.Unlock()
	defer e.removeActiveListener(entry)

	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// ServeListener builds a ListenerServer for cfg via inboundRegistry and serves
// connections on ln until ln is closed or Shutdown is called.
func (e *Engine) ServeListener(cfg ListenerConfig, ln net.Listener) error {
	if e.closed.Load() {
		return ErrEngineClosed
	}

	var guard *ssrf.Guard
	if st := e.state.Load(); st != nil {
		guard = st.guard
	}

	srv, err := e.buildInboundServer(cfg, guard)
	if err != nil {
		return err
	}

	entry := &activeListenerEntry{name: cfg.Name, typ: cfg.Type, ln: ln, srv: srv}
	e.mu.Lock()
	if e.closed.Load() {
		e.mu.Unlock()
		return ErrEngineClosed
	}
	e.activeListeners = append(e.activeListeners, entry)
	e.mu.Unlock()
	defer e.removeActiveListener(entry)

	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// ServeHTTP implements inbound.Backend for HTTP and CONNECT proxy requests.
func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.serveProxyHTTP(w, r)
}

// DialTarget implements inbound.Backend for SOCKS4/SOCKS5/VLESS/Trojan/SS2022 TCP connections.
func (e *Engine) DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
	if e.closed.Load() {
		return nil, ErrEngineClosed
	}
	start := time.Now()
	conn, outboundName, targetIP, meta, err := e.dialWithMeta(ctx, network, addr, subj, "", false)
	if err != nil {
		return nil, err
	}
	e.activeConns.Add(1)
	sc := e.getSubjectCounter(subj.ID)
	if sc != nil {
		sc.requests.Add(1)
		sc.active.Add(1)
	}
	e.emit(pipeline.TrafficEvent{
		Request:  meta,
		Outbound: outboundName,
		TargetIP: targetIP,
		Duration: time.Since(start),
		State:    pipeline.EventStateOpen,
	})
	tc := &trackedConn{
		Conn:     conn,
		engine:   e,
		meta:     meta,
		outbound: outboundName,
		targetIP: targetIP,
		start:    start,
		sc:       sc,
	}
	if subj.ID != "" {
		host, _, _ := net.SplitHostPort(addr)
		tc.unregister = e.tunnels.Register(subj.ID, host, func(string) {
			_ = tc.Close()
		})
	}
	return tc, nil
}

type trackedConn struct {
	net.Conn
	engine     *Engine
	meta       pipeline.RequestMeta
	outbound   string
	targetIP   string
	start      time.Time
	sc         *subjectCounter
	unregister func()
	bytesIn    atomic.Int64
	bytesOut   atomic.Int64
	once       sync.Once
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.bytesIn.Add(int64(n))
		if c.engine != nil {
			c.engine.bytesIn.Add(int64(n))
		}
		if c.sc != nil {
			c.sc.bytesIn.Add(int64(n))
			if c.engine != nil {
				c.engine.bytesIn.Add(int64(n))
			}
		}
	}
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.bytesOut.Add(int64(n))
		if c.engine != nil {
			c.engine.bytesOut.Add(int64(n))
		}
		if c.sc != nil {
			c.sc.bytesOut.Add(int64(n))
			if c.engine != nil {
				c.engine.bytesOut.Add(int64(n))
			}
		}
	}
	return n, err
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.unregister != nil {
			c.unregister()
		}
		if c.sc != nil {
			c.sc.active.Add(-1)
		}
		if c.engine != nil {
			c.engine.activeConns.Add(-1)
			c.engine.emit(pipeline.TrafficEvent{
				Request:  c.meta,
				Outbound: c.outbound,
				TargetIP: c.targetIP,
				Duration: time.Since(c.start),
				BytesIn:  c.bytesIn.Load(),
				BytesOut: c.bytesOut.Load(),
				State:    pipeline.EventStateClosed,
			})
		}
	})
	return err
}

// DialPacket implements inbound.Backend for SOCKS5 UDP ASSOCIATE relays.
func (e *Engine) DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error) {
	if e.closed.Load() {
		return nil, ErrEngineClosed
	}
	st := e.state.Load()
	if err := st.router.Authorize(router.Input{Subject: subj}); err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: e.packetListenControl()}
	return lc.ListenPacket(ctx, "udp", ":0")
}

// ResolvePacketTarget implements inbound.PacketTargetResolver, validating every
// SOCKS5 UDP datagram target against router rules, denied ports, policyEnforcer,
// SplitResolver, and ssrf.Guard before WriteTo.
func (e *Engine) ResolvePacketTarget(ctx context.Context, subj pipeline.Subject, host string, port uint16) (*net.UDPAddr, error) {
	if e.closed.Load() {
		return nil, ErrEngineClosed
	}
	host = strings.TrimSpace(host)
	if host == "" || port == 0 {
		return nil, fmt.Errorf("%w: invalid udp target %q:%d", ssrf.ErrBlocked, host, port)
	}

	start := time.Now()
	in := e.buildRouterInput(ctx, subj, "udp", "udp", host, port, "", "", "", nil, "")
	st, outboundName, _, err := e.resolveOutbound(ctx, in)
	defer st.release()
	meta := pipeline.RequestMeta{
		ID:          e.nextID(),
		Protocol:    "udp",
		Host:        host,
		Port:        port,
		Subject:     subj,
		ClientAddr:  pipeline.ClientAddrFromContext(ctx),
		ProcessPID:  in.Process.PID,
		ProcessName: in.Process.Name,
		ProcessPath: in.Process.Path,
		StartedAt:   start,
	}
	if err != nil {
		e.recordBlocked(meta, outboundName, err)
		return nil, err
	}
	if st.guard != nil && st.guard.HasDeniedPort(port) {
		blockErr := fmt.Errorf("%w: port %d denied by policy", ssrf.ErrBlocked, port)
		e.recordBlocked(meta, outboundName, blockErr)
		return nil, blockErr
	}
	if e.policyEnforcer != nil {
		if err := e.policyEnforcer.CheckTarget(ctx, subj, "udp", host, port); err != nil {
			e.recordBlocked(meta, outboundName, err)
			return nil, err
		}
	}

	if ip, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
		ip = ip.Unmap()
		if st.guard != nil {
			if err := st.guard.CheckAddrPort(netip.AddrPortFrom(ip, port)); err != nil {
				e.recordBlocked(meta, outboundName, err)
				return nil, err
			}
		}
		return &net.UDPAddr{IP: ip.AsSlice(), Port: int(port)}, nil
	}

	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var addrs []netip.Addr
	if st.resolver != nil {
		addrs, err = st.resolver.LookupIP(qctx, "ip", host)
	} else {
		addrs, err = net.DefaultResolver.LookupNetIP(qctx, "ip", host)
	}
	if err != nil {
		e.recordBlocked(meta, outboundName, err)
		return nil, err
	}

	var firstErr error
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		if st.guard != nil {
			if checkErr := st.guard.CheckAddrPort(netip.AddrPortFrom(a, port)); checkErr != nil {
				if firstErr == nil {
					firstErr = checkErr
				}
				continue
			}
		}
		return &net.UDPAddr{IP: a.AsSlice(), Port: int(port)}, nil
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("%w: no permitted addresses for %q", ssrf.ErrBlocked, host)
	}
	e.recordBlocked(meta, outboundName, firstErr)
	return nil, firstErr
}

// DialTargetPacket implements tun.TargetPacketBackend, routing UDP flows through
// matching PacketDialer/pool/chain/graph outbounds and refusing raw UDP on HTTP-only proxies.
func (e *Engine) DialTargetPacket(ctx context.Context, subj pipeline.Subject, addr string) (net.PacketConn, error) {
	if e.closed.Load() {
		return nil, ErrEngineClosed
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("trectacore: invalid udp address %q: %w", addr, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("trectacore: invalid udp port %q in %q", portStr, addr)
	}
	start := time.Now()
	in := e.buildRouterInput(ctx, subj, "udp", "udp", host, uint16(portNum), "", "", "", nil, "")

	st, outboundName, dialer, err := e.resolveOutbound(ctx, in)
	defer st.release()
	meta := pipeline.RequestMeta{
		ID:          e.nextID(),
		Protocol:    "udp",
		Host:        host,
		Port:        uint16(portNum),
		Subject:     subj,
		ClientAddr:  pipeline.ClientAddrFromContext(ctx),
		ProcessPID:  in.Process.PID,
		ProcessName: in.Process.Name,
		ProcessPath: in.Process.Path,
		StartedAt:   start,
	}
	if err != nil {
		e.recordBlocked(meta, outboundName, err)
		return nil, err
	}
	if st.guard != nil && st.guard.HasDeniedPort(uint16(portNum)) {
		blockErr := fmt.Errorf("%w: port %d denied by policy", ssrf.ErrBlocked, portNum)
		e.recordBlocked(meta, outboundName, blockErr)
		return nil, blockErr
	}
	if e.policyEnforcer != nil {
		if err := e.policyEnforcer.CheckTarget(ctx, subj, "udp", host, uint16(portNum)); err != nil {
			e.recordBlocked(meta, outboundName, err)
			return nil, err
		}
	}

	if obCfg, ok := st.outboundCfgs[outboundName]; ok && strings.EqualFold(obCfg.Type, "direct") {
		if ip, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil && st.guard != nil {
			if err := st.guard.CheckAddr(ip); err != nil {
				e.recordBlocked(meta, outboundName, err)
				return nil, err
			}
		}
	}
	dialer, _, err = e.resolveDirectDialer(ctx, st, outboundName, dialer, subj)
	if err != nil {
		e.recordBlocked(meta, outboundName, err)
		return nil, err
	}

	e.totalReqs.Add(1)
	dialCtx := chaos.WithSubject(chaos.WithOutbound(ctx, outboundName), subj.ID)
	usedName := outboundName

	var pc net.PacketConn
	if p, isPool := dialer.(*pool.Pool); isPool {
		key := subj.StickyKey
		if key == "" {
			key = host
		}
		var member string
		pc, member, err = p.DialPacketWithKey(dialCtx, addr, key)
		if member != "" {
			usedName = outboundName + "/" + member
		}
		if errors.Is(err, pool.ErrPacketUnsupported) {
			err = fmt.Errorf("%w: %s", ErrUDPUnsupported, outboundName)
		}
	} else if pd, ok := dialer.(transport.PacketDialer); ok {
		pc, err = pd.DialPacket(dialCtx, addr)
	} else if c, ok := unwrapChainDialer(dialer); ok {
		var conn net.Conn
		conn, err = c.DialContext(dialCtx, "udp", addr)
		if err == nil {
			if pconn, ok := conn.(net.PacketConn); ok {
				pc = pconn
			} else {
				_ = conn.Close()
				err = fmt.Errorf("%w: %s", ErrUDPUnsupported, outboundName)
			}
		}
	} else {
		err = fmt.Errorf("%w: %s", ErrUDPUnsupported, outboundName)
	}

	if err == nil && pc == nil {
		err = ErrUDPUnsupported
	}
	if err != nil {
		ev := pipeline.TrafficEvent{
			Request:  meta,
			Outbound: usedName,
			Duration: time.Since(start),
			Error:    err.Error(),
		}
		if errors.Is(err, ssrf.ErrBlocked) || errors.Is(err, router.ErrPolicyDenied) {
			ev.BlockedReason = err.Error()
			e.blockedReqs.Add(1)
		}
		e.emit(ev)
		return nil, err
	}

	e.activeConns.Add(1)
	sc := e.getSubjectCounter(meta.Subject.ID)
	if sc != nil {
		sc.requests.Add(1)
		sc.active.Add(1)
	}
	e.emit(pipeline.TrafficEvent{
		Request:  meta,
		Outbound: usedName,
		Duration: time.Since(start),
		State:    pipeline.EventStateOpen,
	})
	st.refs.Add(1)
	ob := e.getOutboundCounter(outboundName)
	ob.requests.Add(1)
	ob.active.Add(1)
	tpc := &trackedPacketConn{release: func() { ob.active.Add(-1); st.release() },
		PacketConn: pc,
		engine:     e,
		meta:       meta,
		outbound:   usedName,
		start:      start,
		sc:         sc,
	}
	if meta.Subject.ID != "" {
		tpc.unregister = e.tunnels.Register(meta.Subject.ID, meta.Host, func(string) {
			_ = tpc.Close()
		})
	}
	return tpc, nil
}

type trackedPacketConn struct {
	release func()
	net.PacketConn
	engine     *Engine
	meta       pipeline.RequestMeta
	outbound   string
	start      time.Time
	sc         *subjectCounter
	unregister func()
	bytesIn    atomic.Int64
	bytesOut   atomic.Int64
	once       sync.Once
}

func (c *trackedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if n > 0 {
		c.bytesIn.Add(int64(n))
		if c.engine != nil {
			c.engine.bytesIn.Add(int64(n))
		}
		if c.sc != nil {
			c.sc.bytesIn.Add(int64(n))
			if c.engine != nil {
				c.engine.bytesIn.Add(int64(n))
			}
		}
	}
	return n, addr, err
}

func (c *trackedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if n > 0 {
		c.bytesOut.Add(int64(n))
		if c.engine != nil {
			c.engine.bytesOut.Add(int64(n))
		}
		if c.sc != nil {
			c.sc.bytesOut.Add(int64(n))
			if c.engine != nil {
				c.engine.bytesOut.Add(int64(n))
			}
		}
	}
	return n, err
}

func (c *trackedPacketConn) Close() error {
	err := c.PacketConn.Close()
	c.once.Do(func() {
		if c.release != nil {
			defer c.release()
		}
		if c.unregister != nil {
			c.unregister()
		}
		if c.sc != nil {
			c.sc.active.Add(-1)
		}
		c.engine.activeConns.Add(-1)
		c.engine.emit(pipeline.TrafficEvent{
			Request:  c.meta,
			Outbound: c.outbound,
			Duration: time.Since(c.start),
			BytesIn:  c.bytesIn.Load(),
			BytesOut: c.bytesOut.Load(),
			State:    pipeline.EventStateClosed,
		})
	})
	return err
}

func unwrapChainDialer(d transport.Dialer) (*chain.Chain, bool) {
	if c, ok := d.(*chain.Chain); ok {
		return c, true
	}
	if p, ok := d.(*packetChaosDialer); ok {
		if c, ok := p.raw.(*chain.Chain); ok {
			return c, true
		}
	}
	return nil, false
}

func (e *Engine) bypassSocketControl() func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		if ifIdx := e.bypassIfIdx.Load(); ifIdx != 0 {
			_ = c.Control(func(fd uintptr) {
				_ = applyUnicastIfControl(network, fd, ifIdx)
			})
		}
		return nil
	}
}

func (e *Engine) packetListenControl() func(network, address string, c syscall.RawConn) error {
	return e.bypassSocketControl()
}

// SetBypassIfIndex sets the physical network interface index used for direct
// sockets so TUN default routes cannot capture Engine's own outbound traffic.
func (e *Engine) SetBypassIfIndex(idx uint32) {
	e.bypassIfIdx.Store(idx)
}

func (e *Engine) dialerControl(guard *ssrf.Guard) func(network, address string, c syscall.RawConn) error {
	var guardCtrl func(string, string, syscall.RawConn) error
	if guard != nil {
		guardCtrl = guard.DialerControl()
	}
	bypassCtrl := e.bypassSocketControl()
	return func(network, address string, c syscall.RawConn) error {
		_ = bypassCtrl(network, address, c)
		if guardCtrl != nil {
			return guardCtrl(network, address, c)
		}
		return nil
	}
}

func (e *Engine) getOutboundCounter(name string) *outboundCounter {
	if name == "" {
		return nil
	}
	if v, ok := e.outboundStats.Load(name); ok {
		return v.(*outboundCounter)
	}
	c := &outboundCounter{}
	actual, _ := e.outboundStats.LoadOrStore(name, c)
	return actual.(*outboundCounter)
}

func (e *Engine) getSubjectCounter(id string) *subjectCounter {
	if id == "" {
		return nil
	}
	if v, ok := e.subjectStats.Load(id); ok {
		return v.(*subjectCounter)
	}
	c := &subjectCounter{}
	actual, _ := e.subjectStats.LoadOrStore(id, c)
	return actual.(*subjectCounter)
}

// SubjectStats returns a snapshot of per-subject traffic statistics keyed by Subject.ID.
func (e *Engine) SubjectStats() map[string]SubjectTrafficStats {
	stats := make(map[string]SubjectTrafficStats)
	e.subjectStats.Range(func(k, v any) bool {
		id := k.(string)
		c := v.(*subjectCounter)
		stats[id] = SubjectTrafficStats{
			BytesIn:  c.bytesIn.Load(),
			BytesOut: c.bytesOut.Load(),
			Requests: c.requests.Load(),
			Active:   c.active.Load(),
		}
		return true
	})
	return stats
}

// UpdateUsers performs zero-downtime hot user reload across active listeners
// implementing inbound.UserUpdater, and immediately revokes active tunnels for
// any non-empty subject IDs in revokeIDs.
func (e *Engine) UpdateUsers(listeners []ListenerConfig, revokeIDs []string) error {
	if e.closed.Load() {
		return ErrEngineClosed
	}

	e.mu.Lock()
	entries := append([]*activeListenerEntry(nil), e.activeListeners...)
	e.mu.Unlock()

	var errs []error
	for _, lcfg := range listeners {
		matched := matchActiveListeners(entries, lcfg)
		if len(matched) == 0 {
			continue
		}
		ucfg := toUserUpdateConfig(lcfg)
		for _, entry := range matched {
			if updater, ok := entry.srv.(inbound.UserUpdater); ok {
				if err := updater.UpdateUsers(ucfg); err != nil {
					errs = append(errs, err)
				}
			}
		}
	}

	for _, id := range revokeIDs {
		if id != "" {
			e.RevokeTenant(id, "")
		}
	}
	return errors.Join(errs...)
}

func matchActiveListeners(entries []*activeListenerEntry, lcfg ListenerConfig) []*activeListenerEntry {
	if lcfg.Name != "" {
		var matched []*activeListenerEntry
		for _, entry := range entries {
			if entry.name == lcfg.Name {
				matched = append(matched, entry)
			}
		}
		return matched
	}
	wantType := strings.ToLower(strings.TrimSpace(lcfg.Type))
	if wantType == "" {
		wantType = "mixed"
	}
	var matched []*activeListenerEntry
	for _, entry := range entries {
		entryType := strings.ToLower(strings.TrimSpace(entry.typ))
		if entryType == "" {
			entryType = "mixed"
		}
		if entryType == wantType {
			matched = append(matched, entry)
		}
	}
	if len(matched) == 1 {
		return matched
	}
	return nil
}

func toUserUpdateConfig(lcfg ListenerConfig) inbound.UserUpdateConfig {
	var users []inbound.UserEntry
	appendUser := func(u ListenerUserConfig) {
		users = append(users, inbound.UserEntry{
			ID:       u.ID,
			Username: u.Username,
			Password: u.Password,
			Token:    u.Token,
			UUID:     u.UUID,
			Flow:     u.Flow,
		})
	}
	var tokens []string
	if lcfg.Auth != nil {
		for _, u := range lcfg.Auth.Users {
			appendUser(u)
		}
		tokens = slices.Clone(lcfg.Auth.Tokens)
	}
	for _, u := range lcfg.Users {
		appendUser(u)
	}
	var uuids []string
	if lcfg.Reality != nil {
		uuids = slices.Clone(lcfg.Reality.UUIDs)
	}
	return inbound.UserUpdateConfig{
		Users:        users,
		Tokens:       tokens,
		Password:     lcfg.Password,
		PreSharedKey: lcfg.PreSharedKey,
		UUIDs:        uuids,
	}
}

// Snapshot returns current atomic telemetry counters.
func (e *Engine) Snapshot() StatsSnapshot {
	outbounds := make(map[string]OutboundStats)
	e.outboundStats.Range(func(k, v any) bool {
		name := k.(string)
		c := v.(*outboundCounter)
		outbounds[name] = OutboundStats{
			Requests: c.requests.Load(),
			Active:   c.active.Load(),
			Errors:   c.errors.Load(),
		}
		return true
	})
	if len(outbounds) == 0 {
		outbounds = nil
	}
	return StatsSnapshot{
		ActiveConns: e.activeConns.Load(), BytesIn: e.bytesIn.Load(), BytesOut: e.bytesOut.Load(), DroppedEvents: e.hub.Dropped(),
		TotalRequests:   e.totalReqs.Load(),
		BlockedRequests: e.blockedReqs.Load(),
		ReloadCount:     e.reloadCount.Load(),
		RecentEvents:    e.ring.Len(),
		Outbounds:       outbounds,
	}
}

// RecentEvents returns up to limit recent TrafficEvents in chronological order.
func (e *Engine) RecentEvents(limit int) []pipeline.TrafficEvent {
	return e.ring.List(limit)
}

// DNSResolver returns the active split-DNS resolver configured on Engine.
func (e *Engine) DNSResolver() dns.Resolver {
	st := e.state.Load()
	if st == nil {
		return nil
	}
	return st.resolver
}

// CapturedExchanges returns up to limit recent MITM-decrypted HTTP exchanges.
func (e *Engine) CapturedExchanges(limit int) []mitm.Exchange {
	if e.captures == nil {
		return nil
	}
	return e.captures.list(limit)
}

// CaptureByID returns a captured MITM exchange by ID.
func (e *Engine) CaptureByID(id string) (mitm.Exchange, bool) {
	if e.captures == nil {
		return mitm.Exchange{}, false
	}
	return e.captures.find(id)
}

// VCRInteractions returns up to limit recorded VCR interactions from the active store.
func (e *Engine) VCRInteractions(ctx context.Context, limit int) ([]vcr.Interaction, error) {
	st := e.acquire()
	defer st.release()
	if st == nil || st.vcrStore == nil {
		return nil, nil
	}
	return st.vcrStore.List(ctx, limit)
}

// SubscribeEvents returns a live stream of TrafficEvents until ctx is canceled.
func (e *Engine) SubscribeEvents(ctx context.Context) <-chan pipeline.TrafficEvent {
	return e.hub.Subscribe(ctx, 128)
}

// SubscribeEventsBuffered returns a live stream of TrafficEvents with the requested
// channel buffer size (minimum 128) so high-throughput audit consumers never stall.
func (e *Engine) SubscribeEventsBuffered(ctx context.Context, bufSize int) <-chan pipeline.TrafficEvent {
	if bufSize < 128 {
		bufSize = 128
	}
	return e.hub.Subscribe(ctx, bufSize)
}

// Dialer connects outbound sockets through Engine routing and SSRF policies.
type Dialer struct {
	engine         *Engine
	defaultSubject pipeline.Subject
}

// DialContext opens a connection to addr through the resolved outbound transport.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.engine.closed.Load() {
		return nil, ErrEngineClosed
	}
	subj := d.resolveSubject(ctx)
	return d.engine.DialTarget(ctx, subj, network, addr)
}

func (d *Dialer) resolveSubject(ctx context.Context) pipeline.Subject {
	if subj, ok := SubjectFromContext(ctx); ok {
		return subj
	}
	return d.defaultSubject
}

type roundTripper struct {
	engine         *Engine
	defaultSubject pipeline.Subject
}

func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.engine.closed.Load() {
		return nil, ErrEngineClosed
	}
	subj := rt.defaultSubject
	if ctxSubj, ok := SubjectFromContext(req.Context()); ok {
		subj = ctxSubj
	}

	host := req.URL.Hostname()
	if rawPort := req.URL.Port(); rawPort != "" {
		p, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || p == 0 {
			return nil, fmt.Errorf("trectacore: invalid port %q in URL %q", rawPort, req.URL.String())
		}
	}
	port := resolvePort(req.URL.Scheme, req.URL.Port())
	in := rt.engine.buildRouterInput(req.Context(), subj, "http", "tcp", host, port, req.Method, req.URL.String(), req.URL.Path, req.Header, req.RemoteAddr)

	st, outboundName, dialer, err := rt.engine.resolveOutbound(req.Context(), in)
	defer st.release()
	meta := pipeline.RequestMeta{
		ID:          rt.engine.nextID(),
		Protocol:    "http",
		Method:      req.Method,
		Host:        host,
		Port:        port,
		Path:        req.URL.Path,
		Subject:     subj,
		ClientAddr:  req.RemoteAddr,
		ProcessPID:  in.Process.PID,
		ProcessName: in.Process.Name,
		ProcessPath: in.Process.Path,
		StartedAt:   time.Now(),
	}
	if err != nil {
		rt.engine.recordBlocked(meta, outboundName, err)
		return nil, err
	}
	if st.guard != nil && st.guard.HasDeniedPort(port) {
		blockErr := fmt.Errorf("%w: port %d denied by policy", ssrf.ErrBlocked, port)
		rt.engine.recordBlocked(meta, outboundName, blockErr)
		return nil, blockErr
	}
	if rt.engine.policyEnforcer != nil {
		if err := rt.engine.policyEnforcer.CheckTarget(req.Context(), subj, "tcp", host, port); err != nil {
			rt.engine.recordBlocked(meta, outboundName, err)
			return nil, err
		}
	}
	dialer, transportKey, err := rt.engine.resolveDirectDialer(req.Context(), st, outboundName, dialer, subj)
	if err != nil {
		rt.engine.recordBlocked(meta, outboundName, err)
		return nil, err
	}

	if v := st.selection.Load(); v > 0 && st.pools[outboundName] != nil {
		transportKey += fmt.Sprintf("#%d", v)
	}
	baseRT := st.getOrCreateTransport(transportKey, dialer)

	effectiveRT := wrapRoundTripper(st, baseRT)

	start := time.Now()
	rt.engine.totalReqs.Add(1)
	rt.engine.activeConns.Add(1)
	ctx := WithContextSubject(req.Context(), subj)
	ctx = chaos.WithSubject(chaos.WithOutbound(ctx, outboundName), subj.ID)
	ctx = vcr.WithSubject(ctx, subj.ID)
	ob := rt.engine.getOutboundCounter(outboundName)
	ob.requests.Add(1)
	ob.active.Add(1)
	var sent atomic.Int64
	req = req.WithContext(ctx)
	if req.Body != nil {
		req.Body = &countBody{ReadCloser: req.Body, add: func(n int64) { sent.Add(n); rt.engine.bytesOut.Add(n) }}
	}
	resp, err := effectiveRT.RoundTrip(req)

	ev := pipeline.TrafficEvent{
		Request:  meta,
		Outbound: outboundName,
		Duration: time.Since(start),
	}
	ev.Request.StartedAt = start
	if err != nil {
		ev.Error = err.Error()
		if errors.Is(err, ssrf.ErrBlocked) || errors.Is(err, router.ErrPolicyDenied) {
			ev.BlockedReason = err.Error()
			rt.engine.blockedReqs.Add(1)
		}
	} else if resp != nil {
		ev.StatusCode = resp.StatusCode
		if resp.Body != nil && resp.Body != http.NoBody {
			st.refs.Add(1)
			ev.HeaderDuration = ev.Duration
			ev.State = pipeline.EventStateOpen
			rt.engine.emit(ev)
			var received atomic.Int64
			resp.Body = &countBody{ReadCloser: resp.Body, add: func(n int64) { received.Add(n); rt.engine.bytesIn.Add(n) }, finish: func(end error) {
				defer st.release()
				ev.Duration = time.Since(start)
				ev.BytesIn = received.Load()
				ev.BytesOut = sent.Load()
				ev.State = pipeline.EventStateClosed
				if end != nil && end != io.EOF {
					ev.Error = end.Error()
					ob.errors.Add(1)
				}
				rt.engine.activeConns.Add(-1)
				ob.active.Add(-1)
				rt.engine.emit(ev)
			}}
			return resp, nil
		}
	}
	if err != nil {
		ob.errors.Add(1)
	}
	rt.engine.activeConns.Add(-1)
	ob.active.Add(-1)
	ev.BytesOut = sent.Load()
	ev.State = pipeline.EventStateClosed
	rt.engine.emit(ev)
	return resp, err
}

func (e *Engine) dial(ctx context.Context, network, addr string, subj pipeline.Subject, method string) (net.Conn, string, error) {
	conn, usedName, _, _, err := e.dialWithMeta(ctx, network, addr, subj, method, true)
	return conn, usedName, err
}

func (e *Engine) dialWithMeta(ctx context.Context, network, addr string, subj pipeline.Subject, method string, emitSuccess bool) (net.Conn, string, string, pipeline.RequestMeta, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", "", pipeline.RequestMeta{}, fmt.Errorf("trectacore: invalid address %q: %w", addr, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, "", "", pipeline.RequestMeta{}, fmt.Errorf("trectacore: invalid port %q in %q", portStr, addr)
	}

	in := e.buildRouterInput(ctx, subj, network, network, host, uint16(portNum), method, "", "", nil, "")
	st, outboundName, dialer, err := e.resolveOutbound(ctx, in)
	defer st.release()
	meta := pipeline.RequestMeta{
		ID:          e.nextID(),
		Protocol:    network,
		Method:      method,
		Host:        host,
		Port:        uint16(portNum),
		Subject:     subj,
		ClientAddr:  pipeline.ClientAddrFromContext(ctx),
		ProcessPID:  in.Process.PID,
		ProcessName: in.Process.Name,
		ProcessPath: in.Process.Path,
		StartedAt:   time.Now(),
	}
	if err != nil {
		e.recordBlocked(meta, outboundName, err)
		return nil, outboundName, "", meta, err
	}
	if st.guard != nil && st.guard.HasDeniedPort(uint16(portNum)) {
		blockErr := fmt.Errorf("%w: port %d denied by policy", ssrf.ErrBlocked, portNum)
		e.recordBlocked(meta, outboundName, blockErr)
		return nil, outboundName, "", meta, blockErr
	}
	if e.policyEnforcer != nil {
		if err := e.policyEnforcer.CheckTarget(ctx, subj, network, host, uint16(portNum)); err != nil {
			e.recordBlocked(meta, outboundName, err)
			return nil, outboundName, "", meta, err
		}
	}
	dialer, _, err = e.resolveDirectDialer(ctx, st, outboundName, dialer, subj)
	if err != nil {
		e.recordBlocked(meta, outboundName, err)
		return nil, outboundName, "", meta, err
	}

	e.totalReqs.Add(1)
	obCounter := e.getOutboundCounter(outboundName)
	if obCounter != nil {
		obCounter.requests.Add(1)
		obCounter.active.Add(1)

	}
	ctx = chaos.WithSubject(chaos.WithOutbound(ctx, outboundName), subj.ID)
	var conn net.Conn
	usedName := outboundName
	if p, isPool := dialer.(*pool.Pool); isPool {
		key := subj.StickyKey
		if key == "" {
			key = host
		}
		var member string
		conn, member, err = p.DialWithKey(ctx, network, addr, key)
		if member != "" {
			usedName = outboundName + "/" + member
		}
	} else {
		conn, err = dialer.DialContext(ctx, network, addr)
	}

	if err != nil {
		if obCounter != nil {
			obCounter.active.Add(-1)
			obCounter.errors.Add(1)
		}
		ev := pipeline.TrafficEvent{
			Request:  meta,
			Outbound: usedName,
			Duration: time.Since(meta.StartedAt),
			Error:    err.Error(),
		}
		if errors.Is(err, ssrf.ErrBlocked) || errors.Is(err, router.ErrPolicyDenied) {
			ev.BlockedReason = err.Error()
			e.blockedReqs.Add(1)
		}
		e.emit(ev)
		return nil, usedName, "", meta, err
	}

	var targetIP string
	if conn.RemoteAddr() != nil {
		targetIP = conn.RemoteAddr().String()
	}
	if emitSuccess {
		e.emit(pipeline.TrafficEvent{
			Request:  meta,
			Outbound: usedName,
			TargetIP: targetIP,
			Duration: time.Since(meta.StartedAt),
		})
	}
	st.refs.Add(1)
	return &leasedConn{Conn: conn, release: sync.OnceFunc(func() {
		if obCounter != nil {
			obCounter.active.Add(-1)
		}
		st.release()
	})}, usedName, targetIP, meta, nil
}

func (e *Engine) resolveOutbound(ctx context.Context, in router.Input) (*runtimeState, string, transport.Dialer, error) {
	st := e.acquire()
	if st == nil {
		return nil, "", nil, ErrEngineClosed
	}
	return e.decide(ctx, st, in, &RouteExplanation{})
}

func (e *Engine) decide(ctx context.Context, st *runtimeState, in router.Input, exp *RouteExplanation) (*runtimeState, string, transport.Dialer, error) {
	mode := e.Mode()
	exp.Mode = mode
	exp.MatchedRuleIndex = -1
	if err := st.router.Authorize(in); err != nil {
		exp.DeniedReason = err.Error()
		return st, "", nil, err
	}
	exp.Allowed = true
	in, resolvedIP := attachLazyDestIP(ctx, st, in)
	switch mode {
	case ModeDirect:
		exp.TargetOutbound = "direct"
		exp.MatchedSource = "mode_direct"
	case ModeGlobal:
		target := st.cfg.DefaultOutbound
		if target == "" {
			target = "direct"
		}
		exp.TargetOutbound = target
		exp.MatchedSource = "mode_global"
	default:
		out, idx, src := st.router.MatchWithDetail(in, st.validOutbounds)
		exp.TargetOutbound = out
		exp.MatchedRuleIndex = idx
		if idx >= 0 && idx < len(st.ruleGroups) {
			exp.MatchedRuleGroup = st.ruleGroups[idx]
		}
		exp.MatchedSource = src
	}

	if resolvedIP.IsValid() {
		exp.DestIP = resolvedIP.String()
	}
	outboundName := exp.TargetOutbound
	if outboundName == "block" {
		return st, "block", nil, ErrOutboundBlocked
	}
	if g, isGraph := st.graphs[outboundName]; isGraph {
		hops, err := g.Resolve(in, st.validOutbounds)
		exp.GraphHops = hops
		if err != nil {
			return st, outboundName, nil, fmt.Errorf("trectacore: resolve graph %q: %w", outboundName, err)
		}
		if len(hops) == 1 && hops[0] == "block" {
			return st, outboundName + "->block", nil, ErrOutboundBlocked
		}
		d, err := buildDynamicChain(st, hops, in)
		if err != nil {
			return st, outboundName, nil, err
		}
		return st, outboundName + "->[" + strings.Join(hops, "->") + "]", d, nil
	}
	dialer, ok := st.outbounds[outboundName]
	if !ok {
		return st, outboundName, nil, fmt.Errorf("trectacore: outbound %q not found", outboundName)
	}
	return st, outboundName, dialer, nil
}

func (e *Engine) serveProxyHTTP(w http.ResponseWriter, r *http.Request) {
	subj, ok := inbound.SubjectFromContext(r.Context())
	if !ok {
		subj = subjectFromProxyRequest(r)
	}
	if r.Method == http.MethodConnect {
		e.handleConnect(w, r, subj)
		return
	}
	e.handleHTTPForward(w, r, subj)
}

func (e *Engine) handleConnect(w http.ResponseWriter, r *http.Request, subj pipeline.Subject) {
	e.wg.Add(1)
	defer e.wg.Done()

	start := time.Now()
	target := strings.TrimSpace(r.Host)
	if _, _, err := net.SplitHostPort(target); err != nil {
		bare := strings.Trim(target, "[]")
		if ip, parseErr := netip.ParseAddr(bare); parseErr == nil {
			target = net.JoinHostPort(ip.String(), "443")
		} else if !strings.Contains(target, ":") {
			target = net.JoinHostPort(target, "443")
		}
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		http.Error(w, fmt.Sprintf("trectacore: invalid CONNECT target %q: %v", r.Host, err), http.StatusBadRequest)
		return
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		http.Error(w, fmt.Sprintf("trectacore: invalid CONNECT port %q", portStr), http.StatusBadRequest)
		return
	}

	in := e.buildRouterInput(r.Context(), subj, "connect", "tcp", host, uint16(portNum), http.MethodConnect, target, "", r.Header, r.RemoteAddr)
	st, outboundName, dialer, err := e.resolveOutbound(r.Context(), in)
	defer st.release()
	meta := pipeline.RequestMeta{
		ID:          e.nextID(),
		Protocol:    "connect",
		Method:      http.MethodConnect,
		Host:        host,
		Port:        uint16(portNum),
		Subject:     subj,
		ClientAddr:  r.RemoteAddr,
		ProcessPID:  in.Process.PID,
		ProcessName: in.Process.Name,
		ProcessPath: in.Process.Path,
		StartedAt:   start,
	}
	if err != nil {
		e.recordBlocked(meta, outboundName, err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if st.guard != nil && st.guard.HasDeniedPort(uint16(portNum)) {
		blockErr := fmt.Errorf("%w: port %d denied by policy", ssrf.ErrBlocked, portNum)
		e.recordBlocked(meta, outboundName, blockErr)
		http.Error(w, blockErr.Error(), http.StatusForbidden)
		return
	}
	if e.policyEnforcer != nil {
		if err := e.policyEnforcer.CheckTarget(r.Context(), subj, "tcp", host, uint16(portNum)); err != nil {
			e.recordBlocked(meta, outboundName, err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}
	dialer, _, err = e.resolveDirectDialer(r.Context(), st, outboundName, dialer, subj)
	if err != nil {
		e.recordBlocked(meta, outboundName, err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	if st.mitm != nil && !st.mitm.ShouldBypass(host) {
		e.totalReqs.Add(1)
		ob := e.getOutboundCounter(outboundName)
		ob.requests.Add(1)
		ob.active.Add(1)
		defer ob.active.Add(-1)
		e.activeConns.Add(1)
		defer e.activeConns.Add(-1)
		if sc := e.getSubjectCounter(meta.Subject.ID); sc != nil {
			sc.requests.Add(1)
			sc.active.Add(1)
			defer sc.active.Add(-1)
		}

		dialUpstream := func(ctx context.Context, network, addr string) (net.Conn, error) {
			ctx = chaos.WithSubject(chaos.WithOutbound(ctx, outboundName), subj.ID)
			return dialWithOptionalPool(ctx, dialer, network, addr, subj, host)
		}
		mitmRT := &mitmPolicyRoundTripper{rt: e.RoundTripper(WithClientSubject(subj))}
		tunnelCtx, cancelTunnel := context.WithCancel(r.Context())
		defer cancelTunnel()
		unregister := e.tunnels.Register(subj.ID, host, func(string) {
			cancelTunnel()
		})
		defer unregister()

		e.emit(pipeline.TrafficEvent{
			Request:    meta,
			Outbound:   outboundName + "(mitm)",
			StatusCode: http.StatusOK,
			Duration:   time.Since(start),
			State:      pipeline.EventStateOpen,
		})
		st.mitm.ServeConnect(w, r.WithContext(tunnelCtx), dialUpstream, mitmRT)
		e.emit(pipeline.TrafficEvent{
			Request:    meta,
			Outbound:   outboundName + "(mitm)",
			StatusCode: http.StatusOK,
			Duration:   time.Since(start),
			State:      pipeline.EventStateClosed,
		})
		return
	}

	e.totalReqs.Add(1)
	dialCtx := chaos.WithSubject(chaos.WithOutbound(r.Context(), outboundName), subj.ID)
	upstreamConn, err := dialWithOptionalPool(dialCtx, dialer, "tcp", target, subj, host)
	if err != nil {
		status := http.StatusBadGateway
		ev := pipeline.TrafficEvent{
			Request:    meta,
			Outbound:   outboundName,
			StatusCode: status,
			Duration:   time.Since(start),
			Error:      err.Error(),
		}
		if errors.Is(err, ssrf.ErrBlocked) || errors.Is(err, router.ErrPolicyDenied) {
			status = http.StatusForbidden
			ev.StatusCode = status
			ev.BlockedReason = err.Error()
			e.blockedReqs.Add(1)
		}
		e.emit(ev)
		http.Error(w, err.Error(), status)
		return
	}
	defer upstreamConn.Close()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	ob := e.getOutboundCounter(outboundName)
	ob.requests.Add(1)
	ob.active.Add(1)
	defer ob.active.Add(-1)
	e.activeConns.Add(1)
	defer e.activeConns.Add(-1)
	sc := e.getSubjectCounter(meta.Subject.ID)
	if sc != nil {
		sc.requests.Add(1)
		sc.active.Add(1)
		defer sc.active.Add(-1)
	}

	var targetIP string
	if upstreamConn.RemoteAddr() != nil {
		targetIP = upstreamConn.RemoteAddr().String()
	}
	e.emit(pipeline.TrafficEvent{
		Request:    meta,
		Outbound:   outboundName,
		TargetIP:   targetIP,
		StatusCode: http.StatusOK,
		Duration:   time.Since(start),
		State:      pipeline.EventStateOpen,
	})

	tunnelCtx, cancelTunnel := context.WithCancel(r.Context())
	defer cancelTunnel()
	unregister := e.tunnels.Register(subj.ID, host, func(string) {
		cancelTunnel()
		_ = clientConn.Close()
		_ = upstreamConn.Close()
	})
	defer unregister()

	var clientReader io.Reader = clientConn
	var preBytesOut int64
	if bufRW != nil && bufRW.Reader.Buffered() > 0 {
		n, err := io.CopyN(upstreamConn, bufRW.Reader, int64(bufRW.Reader.Buffered()))
		preBytesOut = n
		if err != nil {
			clientReader = io.MultiReader(bufRW.Reader, clientConn)
		}
	}

	bytesOut, bytesIn := copyBidirectional(tunnelCtx, clientConn, clientReader, upstreamConn, st.cfg.IdleTimeout)
	bytesOut += preBytesOut
	e.bytesIn.Add(bytesIn)
	e.bytesOut.Add(bytesOut)
	if sc != nil {
		sc.bytesIn.Add(bytesIn)
		sc.bytesOut.Add(bytesOut)
	}

	e.emit(pipeline.TrafficEvent{
		Request:    meta,
		Outbound:   outboundName,
		TargetIP:   targetIP,
		StatusCode: http.StatusOK,
		Duration:   time.Since(start),
		BytesIn:    bytesIn,
		BytesOut:   bytesOut,
		State:      pipeline.EventStateClosed,
	})
}

func (e *Engine) handleHTTPForward(w http.ResponseWriter, r *http.Request, subj pipeline.Subject) {
	e.wg.Add(1)
	defer e.wg.Done()

	if !r.URL.IsAbs() {
		http.Error(w, "trectacore: absolute URL required for plain HTTP proxy requests", http.StatusBadRequest)
		return
	}

	outReq := r.Clone(WithContextSubject(r.Context(), subj))
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	resp, err := e.RoundTripper(WithClientSubject(subj)).RoundTrip(outReq)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ssrf.ErrBlocked) || errors.Is(err, router.ErrPolicyDenied) || errors.Is(err, ErrOutboundBlocked) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer resp.Body.Close()

	stripHopByHopHeaders(resp.Header)
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	bp := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bp)
	_, _ = io.CopyBuffer(w, resp.Body, *bp)
}

func (e *Engine) recordBlocked(meta pipeline.RequestMeta, outbound string, err error) {
	e.totalReqs.Add(1)
	e.blockedReqs.Add(1)
	e.emit(pipeline.TrafficEvent{
		Request:       meta,
		Outbound:      outbound,
		StatusCode:    http.StatusForbidden,
		Duration:      time.Since(meta.StartedAt),
		Error:         err.Error(),
		BlockedReason: err.Error(),
	})
}

func (e *Engine) emit(ev pipeline.TrafficEvent) {
	e.ring.Push(ev)
	e.hub.Publish(ev)
}

func (e *Engine) nextID() string {
	return strconv.FormatUint(e.reqSeq.Add(1), 10)
}

// InboundSpec converts a ListenerConfig and runtime dependencies into an inbound.Spec.
func InboundSpec(lcfg ListenerConfig, backend inbound.Backend, guard *ssrf.Guard) inbound.Spec {
	requireAuth := len(lcfg.Users) > 0 || (lcfg.Auth != nil && lcfg.Auth.Required && !lcfg.Auth.AllowAnonymous && strings.ToLower(strings.TrimSpace(lcfg.Auth.Mode)) != "none")
	tlsEnabled := lcfg.TLS != nil && lcfg.TLS.Enabled
	isPublic := inbound.IsPublicListenerType(lcfg.Type) || (strings.TrimSpace(lcfg.Listen) != "" && inbound.IsPublicListenAddr(lcfg.Listen))

	var tunnels *inbound.TunnelRegistry
	if tp, ok := backend.(interface {
		TunnelRegistry() *inbound.TunnelRegistry
	}); ok {
		tunnels = tp.TunnelRegistry()
	}

	spec := inbound.Spec{
		Name:                 lcfg.Name,
		Type:                 lcfg.Type,
		Listen:               lcfg.Listen,
		Backend:              backend,
		Users:                toInboundUsers(lcfg.Users),
		Method:               lcfg.Method,
		PreSharedKey:         lcfg.PreSharedKey,
		Password:             lcfg.Password,
		TrustProxyHdrs:       lcfg.TrustProxyHdrs,
		AllowLegacyProtocols: !requireAuth && !tlsEnabled && !isPublic,
		Guard:                guard,
		Tunnels:              tunnels,
		Options:              maps.Clone(lcfg.Options),
	}
	if lcfg.Auth != nil {
		spec.Auth = &inbound.AuthSpec{
			Required:       lcfg.Auth.Required,
			Mode:           lcfg.Auth.Mode,
			Users:          toInboundUsers(lcfg.Auth.Users),
			Tokens:         slices.Clone(lcfg.Auth.Tokens),
			AllowAnonymous: lcfg.Auth.AllowAnonymous,
		}
	}
	if lcfg.TLS != nil {
		spec.TLS = &inbound.TLSSpec{
			Enabled:           lcfg.TLS.Enabled,
			CertPath:          lcfg.TLS.CertPath,
			KeyPath:           lcfg.TLS.KeyPath,
			CertPEM:           lcfg.TLS.CertPEM,
			KeyPEM:            lcfg.TLS.KeyPEM,
			ClientCA:          lcfg.TLS.ClientCA,
			ClientCAPEM:       lcfg.TLS.ClientCAPEM,
			RequireClientCert: lcfg.TLS.RequireClientCert,
			ServerName:        lcfg.TLS.ServerName,
			ALPN:              slices.Clone(lcfg.TLS.ALPN),
			MinVersion:        lcfg.TLS.MinVersion,
			ACME:              toInboundACME(lcfg.TLS.ACME),
		}
	}
	if lcfg.ACME != nil {
		spec.ACME = toInboundACME(lcfg.ACME)
	}
	if lcfg.Reality != nil {
		spec.Reality = &inbound.RealitySpec{
			PrivateKey:  lcfg.Reality.PrivateKey,
			PublicKey:   lcfg.Reality.PublicKey,
			ShortIDs:    slices.Clone(lcfg.Reality.ShortIDs),
			Dest:        lcfg.Reality.Dest,
			ServerNames: slices.Clone(lcfg.Reality.ServerNames),
			MaxTimeDiff: lcfg.Reality.MaxTimeDiff,
			UUIDs:       slices.Clone(lcfg.Reality.UUIDs),
		}
	}
	if lcfg.Fallback != nil {
		spec.Fallback = &inbound.FallbackSpec{
			Addr:       lcfg.Fallback.Addr,
			RootDir:    lcfg.Fallback.RootDir,
			StaticHTML: lcfg.Fallback.StaticHTML,
			StatusCode: lcfg.Fallback.StatusCode,
			TLS:        lcfg.Fallback.TLS,
			ServerName: lcfg.Fallback.ServerName,
		}
	}
	if lcfg.Transport != nil {
		spec.Transport = &inbound.TransportSpec{
			Type:       lcfg.Transport.Type,
			Path:       lcfg.Transport.Path,
			HostHeader: lcfg.Transport.HostHeader,
			Headers:    maps.Clone(lcfg.Transport.Headers),
		}
	}
	if len(lcfg.Services) > 0 {
		spec.Services = toInboundEgressServices(lcfg.Services)
	}
	if lcfg.Egress != nil {
		spec.Egress = toInboundEgress(lcfg.Egress)
	}
	return spec
}

func toInboundEgressServices(svcs []EgressServiceConfig) []inbound.EgressServiceSpec {
	if len(svcs) == 0 {
		return nil
	}
	out := make([]inbound.EgressServiceSpec, len(svcs))
	for i, s := range svcs {
		var rl *inbound.RateLimitSpec
		if s.RateLimit != nil {
			rl = &inbound.RateLimitSpec{
				RequestsPerSecond: s.RateLimit.RequestsPerSecond,
				Burst:             s.RateLimit.Burst,
				MaxConcurrent:     s.RateLimit.MaxConcurrent,
				BandwidthBytesPS:  s.RateLimit.BandwidthBytesPS,
				MonthlyQuotaBytes: s.RateLimit.MonthlyQuotaBytes,
				Window:            s.RateLimit.Window,
			}
		}
		out[i] = inbound.EgressServiceSpec{
			Name:               s.Name,
			PathPrefix:         s.PathPrefix,
			HostHeader:         s.HostHeader,
			TargetBaseURL:      s.TargetBaseURL,
			InjectHeaders:      maps.Clone(s.InjectHeaders),
			StripHeaders:       slices.Clone(s.StripHeaders),
			MTLSClientCert:     s.MTLSClientCert,
			MTLSClientKey:      s.MTLSClientKey,
			MTLSCACert:         s.MTLSCACert,
			InsecureSkipVerify: s.InsecureSkipVerify,
			AllowedSubjects:    slices.Clone(s.AllowedSubjects),
			RateLimit:          rl,
			CacheTTL:           s.CacheTTL,
		}
	}
	return out
}

func toInboundEgress(ec *EgressConfig) *inbound.EgressSpec {
	if ec == nil {
		return nil
	}
	return &inbound.EgressSpec{
		Services:      toInboundEgressServices(ec.Services),
		RedisAddr:     ec.RedisAddr,
		RedisPassword: ec.RedisPassword,
		RedisDB:       ec.RedisDB,
		VaultAddr:     ec.VaultAddr,
		VaultToken:    ec.VaultToken,
		JWTIssuer:     ec.JWTIssuer,
		JWTAudience:   ec.JWTAudience,
		JWTSecret:     ec.JWTSecret,
		JWKSURL:       ec.JWKSURL,
		APIKeys:       maps.Clone(ec.APIKeys),
		AuditEnabled:  ec.AuditEnabled,
		AuditLogPath:  ec.AuditLogPath,
		OTelEndpoint:  ec.OTelEndpoint,
		OTelService:   ec.OTelService,
	}
}

func toInboundUsers(users []ListenerUserConfig) []inbound.UserSpec {
	if len(users) == 0 {
		return nil
	}
	out := make([]inbound.UserSpec, len(users))
	for i, u := range users {
		out[i] = inbound.UserSpec{
			ID:       u.ID,
			Username: u.Username,
			Password: u.Password,
			Token:    u.Token,
			UUID:     u.UUID,
			Flow:     u.Flow,
			Role:     u.Role,
			Tags:     maps.Clone(u.Tags),
		}
	}
	return out
}

func toInboundACME(acme *ACMEConfig) *inbound.ACMESpec {
	if acme == nil {
		return nil
	}
	return &inbound.ACMESpec{
		Enabled:      acme.Enabled,
		Domains:      slices.Clone(acme.Domains),
		Email:        acme.Email,
		CacheDir:     acme.CacheDir,
		DirectoryURL: acme.DirectoryURL,
		Challenge:    acme.Challenge,
		HTTPAddr:     acme.HTTPAddr,
	}
}

func cloneConfigForHardening(cfg *Config) *Config {
	if cfg == nil {
		return nil
	}
	cloned := *cfg
	cloned.Listeners = slices.Clone(cfg.Listeners)
	cloned.SSRF.AllowCIDRs = slices.Clone(cfg.SSRF.AllowCIDRs)
	cloned.SSRF.DenyCIDRs = slices.Clone(cfg.SSRF.DenyCIDRs)
	cloned.SSRF.DenyPorts = slices.Clone(cfg.SSRF.DenyPorts)
	cloned.DNS.DefaultUpstreams = slices.Clone(cfg.DNS.DefaultUpstreams)
	cloned.DNS.Rules = slices.Clone(cfg.DNS.Rules)
	cloned.Subjects = slices.Clone(cfg.Subjects)
	cloned.Outbounds = slices.Clone(cfg.Outbounds)
	cloned.Routes = slices.Clone(cfg.Routes)
	return &cloned
}

// OutboundSpec converts an OutboundConfig and runtime dependencies into a transport.Spec.
func OutboundSpec(
	ob OutboundConfig,
	timeout time.Duration,
	guard *ssrf.Guard,
	dialControl, packetControl func(string, string, syscall.RawConn) error,
	resolver dns.Resolver,
) transport.Spec {
	return transport.Spec{
		Name:               ob.Name,
		Type:               ob.Type,
		Addr:               ob.Addr,
		LocalAddr:          ob.LocalAddr,
		Username:           ob.Username,
		Password:           ob.Password,
		Bearer:             ob.Bearer,
		TLS:                ob.TLS,
		ServerName:         ob.ServerName,
		InsecureSkipVerify: ob.InsecureSkipVerify,
		Timeout:            timeout,
		Guard:              guard,
		Control:            dialControl,
		PacketControl:      packetControl,
		Resolver:           resolver,
		Transport:          ob.Transport,
		Path:               ob.Path,
		HostHeader:         ob.HostHeader,
		Headers:            ob.Headers,
		ALPN:               ob.ALPN,
		Fingerprint:        ob.Fingerprint,
		Method:             ob.Method,
		UUID:               ob.UUID,
		Flow:               ob.Flow,
		PublicKey:          ob.PublicKey,
		PrivateKey:         ob.PrivateKey,
		Passphrase:         ob.Passphrase,
		PreSharedKey:       ob.PreSharedKey,
		ShortID:            ob.ShortID,
		KnownHosts:         ob.KnownHosts,
		Endpoint:           ob.Endpoint,
		LocalIPs:           ob.LocalIPs,
		DNSServers:         ob.DNSServers,
		MTU:                ob.MTU,
		KeepAlive:          ob.KeepAlive,
		Options:            ob.Options,
	}
}

func buildRuntimeState(
	cfg *Config,
	reg *transport.Registry,
	extVCRStore vcr.Store,
	extCA *mitm.CA,
	extMITMCfg *mitm.Config,
	extGeo geo.Matcher,
	onCapture func(mitm.Exchange),
	controlFor func(*ssrf.Guard) func(string, string, syscall.RawConn) error,
) (*runtimeState, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	hasPublicListener := false
	for _, ln := range cfg.Listeners {
		if inbound.IsPublicListenerType(ln.Type) {
			hasPublicListener = true
			break
		}
	}
	if hasPublicListener {
		cfg = cloneConfigForHardening(cfg)
		if err := HardenPublicServerConfig(cfg); err != nil {
			return nil, err
		}
	}
	if cfg.Egress != nil {
		for _, ln := range cfg.Listeners {
			if ln.Egress == nil {
				if !hasPublicListener {
					cfg = cloneConfigForHardening(cfg)
				}
				for i := range cfg.Listeners {
					if cfg.Listeners[i].Egress == nil {
						cfg.Listeners[i].Egress = cfg.Egress
					}
				}
				break
			}
		}
	}
	mode, err := NormalizeMode(cfg.Mode)
	if err != nil {
		return nil, err
	}

	guard, err := ssrf.NewGuard(ssrf.Policy{
		DenyPrivateNetworks: cfg.SSRF.DenyPrivateNetworks,
		AllowCIDRs:          cfg.SSRF.AllowCIDRs,
		DenyCIDRs:           cfg.SSRF.DenyCIDRs,
		DenyPorts:           cfg.SSRF.DenyPorts,
	})
	if err != nil {
		return nil, err
	}
	var dialControl func(string, string, syscall.RawConn) error
	var bypassCtrl func(string, string, syscall.RawConn) error
	if controlFor != nil {
		dialControl = controlFor(guard)
		bypassCtrl = controlFor(nil)
	}

	resolver, err := buildDNSResolver(cfg.DNS, bypassCtrl)
	if err != nil {
		return nil, err
	}

	geoMatcher := extGeo
	if geoMatcher == nil {
		db, err := geo.Load(geo.Options{
			GeoIPPath:              cfg.Geo.GeoIPPath,
			GeoSitePath:            cfg.Geo.GeoSitePath,
			DisableBuiltinFallback: cfg.Geo.DisableBuiltinFallback,
		})
		if err != nil {
			return nil, fmt.Errorf("trectacore: load geo database: %w", err)
		}
		geoMatcher = db
	}

	chaosMW := chaos.NewMiddleware(cfg.Chaos)

	outbounds := make(map[string]transport.Dialer, len(cfg.Outbounds)+1)
	rawOutbounds := make(map[string]transport.Dialer, len(cfg.Outbounds)+1)
	outboundCfgByName := make(map[string]OutboundConfig, len(cfg.Outbounds))
	pools := make(map[string]*pool.Pool)
	graphs := make(map[string]*router.Graph)
	validOutbounds := map[string]struct{}{
		"block":  {},
		"direct": {},
	}
	var closers []io.Closer
	built := false
	defer func() {
		if !built {
			for i := len(closers) - 1; i >= 0; i-- {
				_ = closers[i].Close()
			}
		}
	}()

	// Build concrete outbounds first so chain, pool, and graph outbounds can reference them.
	for _, ob := range cfg.Outbounds {
		outboundCfgByName[ob.Name] = ob
		if strings.EqualFold(ob.Type, "pool") || strings.EqualFold(ob.Type, "chain") || strings.EqualFold(ob.Type, "graph") {
			continue
		}
		d, err := reg.Build(OutboundSpec(ob, cfg.DialTimeout, guard, dialControl, bypassCtrl, resolver))
		if err != nil {
			return nil, fmt.Errorf("trectacore: build outbound %q: %w", ob.Name, err)
		}
		rawOutbounds[ob.Name] = d
		if c, ok := d.(io.Closer); ok {
			closers = append(closers, c)
		}
		outbounds[ob.Name] = wrapDialerWithChaos(chaosMW, d)
		validOutbounds[ob.Name] = struct{}{}
	}

	// Ensure built-in "direct" outbound always exists unless explicitly overridden.
	if _, hasDirect := outbounds["direct"]; !hasDirect {
		directCfg := OutboundConfig{Name: "direct", Type: "direct"}
		d, err := reg.Build(OutboundSpec(directCfg, cfg.DialTimeout, guard, dialControl, bypassCtrl, resolver))
		if err != nil {
			return nil, err
		}
		rawOutbounds["direct"] = d
		if c, ok := d.(io.Closer); ok {
			closers = append(closers, c)
		}
		outboundCfgByName["direct"] = directCfg
		outbounds["direct"] = wrapDialerWithChaos(chaosMW, d)
		validOutbounds["direct"] = struct{}{}
	}

	// Build chain outbounds over concrete hops.
	for _, ob := range cfg.Outbounds {
		if !strings.EqualFold(ob.Type, "chain") {
			continue
		}
		hops := make([]chain.Hop, 0, len(ob.Chain))
		for _, hopName := range ob.Chain {
			d, ok := rawOutbounds[hopName]
			if !ok {
				return nil, fmt.Errorf("trectacore: chain %q hop %q must be a concrete non-pool/non-chain outbound", ob.Name, hopName)
			}
			hopCfg := outboundCfgByName[hopName]
			hops = append(hops, chain.Hop{
				Addr:   extractHopAddr(hopCfg.Addr, hopCfg.Type),
				Dialer: d,
			})
		}
		c, err := chain.New(hops...)
		if err != nil {
			return nil, fmt.Errorf("trectacore: build chain %q: %w", ob.Name, err)
		}
		rawOutbounds[ob.Name] = c
		outbounds[ob.Name] = wrapDialerWithChaos(chaosMW, c)
		validOutbounds[ob.Name] = struct{}{}
	}

	// Build pool outbounds in topological order so nested pools (e.g. select -> url-test)
	// resolve regardless of slice order.
	var pendingPools []OutboundConfig
	for _, ob := range cfg.Outbounds {
		if strings.EqualFold(ob.Type, "pool") {
			pendingPools = append(pendingPools, ob)
		}
	}
	for len(pendingPools) > 0 {
		var nextPending []OutboundConfig
		progressed := false
		for _, ob := range pendingPools {
			memberNames, err := expandPoolMembers(ob, cfg.Outbounds)
			if err != nil {
				return nil, fmt.Errorf("trectacore: expand pool %q: %w", ob.Name, err)
			}
			members := make([]pool.MemberSpec, 0, len(memberNames))
			deferred := false
			for _, memberName := range memberNames {
				d, ok := outbounds[memberName]
				if !ok {
					if mCfg, exists := outboundCfgByName[memberName]; exists && strings.EqualFold(mCfg.Type, "pool") {
						deferred = true
						break
					}
					return nil, fmt.Errorf("trectacore: pool %q member %q must be a non-pool outbound", ob.Name, memberName)
				}
				members = append(members, pool.MemberSpec{
					Name:   memberName,
					Dialer: d,
				})
			}
			if deferred {
				nextPending = append(nextPending, ob)
				continue
			}
			p, err := pool.New(members, pool.Options{
				Strategy:      pool.Strategy(ob.Pool.Strategy),
				Selected:      ob.Pool.Selected,
				Tolerance:     time.Duration(ob.Pool.Tolerance) * time.Millisecond,
				StickyTTL:     ob.Pool.StickyTTL,
				Cooldown:      ob.Pool.Cooldown,
				FailThreshold: ob.Pool.FailThreshold,
			})
			if err != nil {
				return nil, fmt.Errorf("trectacore: build pool %q: %w", ob.Name, err)
			}
			pools[ob.Name] = p
			outbounds[ob.Name] = p
			validOutbounds[ob.Name] = struct{}{}
			progressed = true
		}
		if !progressed {
			stuck := make([]string, 0, len(pendingPools))
			for _, ob := range pendingPools {
				stuck = append(stuck, ob.Name)
			}
			return nil, fmt.Errorf("trectacore: pool dependency cycle detected among %v", stuck)
		}
		pendingPools = nextPending
	}

	for _, ob := range cfg.Outbounds {
		if !strings.EqualFold(ob.Type, "graph") || ob.Graph == nil {
			continue
		}
		nodes := make(map[string]router.GraphNode, len(ob.Graph.Nodes))
		for nodeName, nodeCfg := range ob.Graph.Nodes {
			nodeRules := make([]router.RuleSpec, len(nodeCfg.Rules))
			for i, r := range nodeCfg.Rules {
				nodeRules[i] = toRouterRule(r)
			}
			nodes[nodeName] = router.GraphNode{
				Name:    nodeName,
				Rules:   nodeRules,
				Default: nodeCfg.Default,
				Next:    nodeCfg.Next,
			}
		}
		g := &router.Graph{
			Entry: ob.Graph.Entry,
			Nodes: nodes,
			Geo:   geoMatcher,
		}
		g.Compile()
		graphs[ob.Name] = g
		validOutbounds[ob.Name] = struct{}{}
	}

	subjPolicies := make([]router.SubjectPolicy, len(cfg.Subjects))
	for i, s := range cfg.Subjects {
		subjPolicies[i] = router.SubjectPolicy{
			ID:           s.ID,
			AllowDomains: s.AllowDomains,
			AllowPorts:   s.AllowPorts,
			AllowMethods: s.AllowMethods,
		}
	}

	effectiveRoutes, ruleGroups := cfg.EffectiveRoutes()
	rules := make([]router.RuleSpec, len(effectiveRoutes))
	for i, r := range effectiveRoutes {
		rules[i] = toRouterRule(r)
	}

	idleTimeout := cfg.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 90 * time.Second
	}

	httpClients := make(map[string]*http.Transport, len(outbounds))
	for name, dialer := range outbounds {
		httpClients[name] = newOutboundHTTPTransport(dialer, idleTimeout)
	}

	vcrMode := vcr.Mode(strings.ToLower(strings.TrimSpace(cfg.VCR.Mode)))
	vcrStore := extVCRStore
	ownsVCR := false
	if vcrStore == nil && vcrMode != "" && vcrMode != vcr.ModeOff {
		if cfg.VCR.JSONPath != "" {
			js, err := vcr.NewJSONFileStore(cfg.VCR.JSONPath)
			if err != nil {
				return nil, fmt.Errorf("trectacore: open vcr json store: %w", err)
			}
			vcrStore = js
			ownsVCR = true
		} else {
			vcrStore = vcr.NewMemoryStore()
			ownsVCR = true
		}
	}

	var mitmInt *mitm.Interceptor
	if cfg.MITM.Enabled {
		ca := extCA
		if ca == nil && extMITMCfg != nil && extMITMCfg.CA != nil {
			ca = extMITMCfg.CA
		}
		if ca == nil && cfg.MITM.CertPath != "" && cfg.MITM.KeyPath != "" {
			loaded, err := mitm.LoadCA(cfg.MITM.CertPath, cfg.MITM.KeyPath)
			if err != nil {
				return nil, fmt.Errorf("trectacore: load mitm ca: %w", err)
			}
			ca = loaded
		}
		if ca == nil {
			generated, err := mitm.GenerateCA("trecta-mitm-ca", 365*24*time.Hour)
			if err != nil {
				return nil, fmt.Errorf("trectacore: generate mitm ca: %w", err)
			}
			ca = generated
		}
		mitmCfg := mitm.Config{
			CA:              ca,
			BypassDomains:   cfg.MITM.BypassDomains,
			BypassSuffixes:  cfg.MITM.BypassSuffixes,
			MaxCaptureBytes: cfg.MITM.MaxCaptureBytes,
			OnExchange:      onCapture,
		}
		if extMITMCfg != nil {
			if len(mitmCfg.BypassDomains) == 0 && len(extMITMCfg.BypassDomains) > 0 {
				mitmCfg.BypassDomains = extMITMCfg.BypassDomains
			}
			if len(mitmCfg.BypassSuffixes) == 0 && len(extMITMCfg.BypassSuffixes) > 0 {
				mitmCfg.BypassSuffixes = extMITMCfg.BypassSuffixes
			}
			if mitmCfg.MaxCaptureBytes == 0 && extMITMCfg.MaxCaptureBytes > 0 {
				mitmCfg.MaxCaptureBytes = extMITMCfg.MaxCaptureBytes
			}
			if extMITMCfg.IdleTimeout > 0 {
				mitmCfg.IdleTimeout = extMITMCfg.IdleTimeout
			}
			if extMITMCfg.EnableHTTP2 {
				mitmCfg.EnableHTTP2 = true
			}
			if extMITMCfg.WrapRequestBody != nil {
				mitmCfg.WrapRequestBody = extMITMCfg.WrapRequestBody
			}
			if extMITMCfg.WrapResponseBody != nil {
				mitmCfg.WrapResponseBody = extMITMCfg.WrapResponseBody
			}
			if extMITMCfg.CheckRequest != nil {
				mitmCfg.CheckRequest = extMITMCfg.CheckRequest
			}
			if extMITMCfg.OnExchange != nil {
				extOnExchange := extMITMCfg.OnExchange
				baseOnCapture := onCapture
				mitmCfg.OnExchange = func(ex mitm.Exchange) {
					if baseOnCapture != nil {
						baseOnCapture(ex)
					}
					extOnExchange(ex)
				}
			}
		}
		mitmInt = mitm.NewInterceptor(mitmCfg)
	}

	r := router.NewWithGeo(subjPolicies, rules, cfg.DefaultOutbound, geoMatcher)
	needsDestIP := r.NeedsDestIP()
	if !needsDestIP {
		for _, g := range graphs {
			if g.NeedsDestIP() {
				needsDestIP = true
				break
			}
		}
	}

	built = true
	return &runtimeState{
		cfg:            cfg,
		mode:           mode,
		guard:          guard,
		resolver:       resolver,
		geoMatcher:     geoMatcher,
		needsDestIP:    needsDestIP,
		router:         r,
		ruleGroups:     ruleGroups,
		outbounds:      outbounds,
		rawOutbounds:   rawOutbounds,
		outboundCfgs:   outboundCfgByName,
		pools:          pools,
		graphs:         graphs,
		validOutbounds: validOutbounds,
		httpClients:    httpClients,
		closers:        closers,
		chaos:          chaosMW,
		vcrMode:        vcrMode,
		vcrStore:       vcrStore,
		ownsVCRStore:   ownsVCR,
		mitm:           mitmInt,
	}, nil
}

func dialWithOptionalPool(ctx context.Context, d transport.Dialer, network, addr string, subj pipeline.Subject, host string) (net.Conn, error) {
	if p, ok := d.(*pool.Pool); ok {
		key := subj.StickyKey
		if key == "" {
			key = host
		}
		conn, _, err := p.DialWithKey(ctx, network, addr, key)
		return conn, err
	}
	return d.DialContext(ctx, network, addr)
}

func subjectFromProxyRequest(r *http.Request) pipeline.Subject {
	auth := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if auth == "" {
		return pipeline.Subject{}
	}
	scheme, creds, ok := strings.Cut(auth, " ")
	if !ok {
		return pipeline.Subject{}
	}
	switch strings.ToLower(scheme) {
	case "basic":
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(creds))
		if err != nil {
			return pipeline.Subject{}
		}
		user, _, _ := strings.Cut(string(decoded), ":")
		return pipeline.ParseUsernameRouting(user)
	case "bearer":
		return pipeline.Subject{
			ID:         "bearer",
			AuthMethod: "bearer",
		}
	default:
		return pipeline.Subject{}
	}
}

func resolvePort(scheme, rawPort string) uint16 {
	if rawPort != "" {
		if p, err := strconv.ParseUint(rawPort, 10, 16); err == nil {
			return uint16(p)
		}
	}
	if strings.EqualFold(scheme, "https") {
		return 443
	}
	return 80
}

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func copyBidirectional(ctx context.Context, clientConn net.Conn, clientReader io.Reader, upstreamConn net.Conn, idleTimeout time.Duration) (bytesOut, bytesIn int64) {
	var outCounter, inCounter atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)

	go func() {
		defer wg.Done()
		_, _ = inbound.SpliceRelayChunked(ctx, upstreamConn, clientReader, idleTimeout, &outCounter)
		closeWrite(upstreamConn)
	}()

	_, _ = inbound.SpliceRelayChunked(ctx, clientConn, upstreamConn, idleTimeout, &inCounter)
	closeWrite(clientConn)

	wg.Wait()
	return outCounter.Load(), inCounter.Load()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, vals := range src {
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func buildDNSResolver(cfg DNSConfig, dialControl func(string, string, syscall.RawConn) error) (dns.Resolver, error) {
	if len(cfg.DefaultUpstreams) == 0 && len(cfg.Rules) == 0 &&
		cfg.MinTTL == 0 && cfg.MaxTTL == 0 && cfg.QueryTimeout == 0 && !cfg.DoHUseGET {
		return nil, nil
	}
	rules := make([]dns.Rule, len(cfg.Rules))
	for i, r := range cfg.Rules {
		rules[i] = dns.Rule{
			DomainSuffix: r.DomainSuffix,
			Upstreams:    r.Upstreams,
		}
	}
	var dialerFn func(ctx context.Context, network, addr string) (net.Conn, error)
	if dialControl != nil {
		timeout := cfg.QueryTimeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		nd := &net.Dialer{
			Timeout: timeout,
			Control: dialControl,
		}
		dialerFn = nd.DialContext
	}
	return dns.NewSplitResolver(dns.Config{
		DefaultUpstreams: cfg.DefaultUpstreams,
		Rules:            rules,
		MinTTL:           cfg.MinTTL,
		MaxTTL:           cfg.MaxTTL,
		QueryTimeout:     cfg.QueryTimeout,
		DoHUseGET:        cfg.DoHUseGET,
		Dialer:           dialerFn,
	})
}

func extractHopAddr(rawAddr, typ string) string {
	rawAddr = strings.TrimSpace(rawAddr)
	if rawAddr == "" || !strings.Contains(rawAddr, "://") {
		return rawAddr
	}
	u, err := url.Parse(rawAddr)
	if err != nil || u.Host == "" {
		return rawAddr
	}
	if _, _, err := net.SplitHostPort(u.Host); err == nil {
		return u.Host
	}
	defaultPort := "80"
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "https":
		defaultPort = "443"
	case "socks5":
		defaultPort = "1080"
	case "http":
		defaultPort = "8080"
	}
	return net.JoinHostPort(strings.Trim(u.Host, "[]"), defaultPort)
}

func toRouterRule(r RouteConfig) router.RuleSpec {
	spec := toRouterMatchOnly(r.Match)
	spec.Outbound = r.Outbound
	spec.Next = r.Next
	return spec
}

func toRouterMatchOnly(m MatchRule) router.RuleSpec {
	var ranges []router.PortRange
	if len(m.PortRanges) > 0 {
		ranges = make([]router.PortRange, len(m.PortRanges))
		for i, pr := range m.PortRanges {
			ranges[i] = router.PortRange{Min: pr.Min, Max: pr.Max}
		}
	}
	var allOf []router.RuleSpec
	if len(m.AllOf) > 0 {
		allOf = make([]router.RuleSpec, len(m.AllOf))
		for i, sub := range m.AllOf {
			allOf[i] = toRouterMatchOnly(sub)
		}
	}
	var anyOf []router.RuleSpec
	if len(m.AnyOf) > 0 {
		anyOf = make([]router.RuleSpec, len(m.AnyOf))
		for i, sub := range m.AnyOf {
			anyOf[i] = toRouterMatchOnly(sub)
		}
	}
	var notRule *router.RuleSpec
	if m.Not != nil {
		nr := toRouterMatchOnly(*m.Not)
		notRule = &nr
	}
	return router.RuleSpec{
		Subjects:       m.Subjects,
		SubjectTags:    m.SubjectTags,
		Protocols:      m.Protocols,
		Networks:       m.Networks,
		ExactDomains:   m.ExactDomains,
		DomainSuffix:   m.DomainSuffix,
		DomainKeywords: m.DomainKeywords,
		DomainRegex:    m.DomainRegex,
		GeoIP:          m.GeoIP,
		GeoSite:        m.GeoSite,
		DestCIDRs:      m.DestCIDRs,
		ClientCIDRs:    m.ClientCIDRs,
		Ports:          m.Ports,
		PortRanges:     ranges,
		Methods:        m.Methods,
		URLRegex:       m.URLRegex,
		PathPrefixes:   m.PathPrefixes,
		Headers:        m.Headers,
		QueryParams:    m.QueryParams,
		ProcessNames:   m.ProcessNames,
		ProcessPaths:   m.ProcessPaths,
		AllOf:          allOf,
		AnyOf:          anyOf,
		Not:            notRule,
	}
}

func (e *Engine) resolveDirectDialer(ctx context.Context, st *runtimeState, outboundName string, dialer transport.Dialer, subj pipeline.Subject) (transport.Dialer, string, error) {
	if e.policyEnforcer == nil {
		return dialer, outboundName, nil
	}
	obCfg, ok := st.outboundCfgs[outboundName]
	if !ok || !strings.EqualFold(obCfg.Type, "direct") {
		return dialer, outboundName, nil
	}
	egressIP, ok := e.policyEnforcer.ResolveEgressIP(ctx, subj)
	if !ok || !egressIP.IsValid() {
		return dialer, outboundName, nil
	}
	spec := OutboundSpec(obCfg, st.cfg.DialTimeout, st.guard, e.dialerControl(st.guard), e.dialerControl(nil), st.resolver)
	spec.LocalAddr = egressIP.String()
	dd, err := transport.NewDirectDialer(spec)
	if err != nil {
		return nil, outboundName, err
	}
	return wrapDialerWithChaos(st.chaos, dd), outboundName + "@" + egressIP.String(), nil
}

func (e *Engine) buildRouterInput(
	ctx context.Context,
	subj pipeline.Subject,
	protocol, network, host string,
	port uint16,
	method, rawURL, path string,
	headers http.Header,
	remoteAddr string,
) router.Input {
	in := router.Input{
		Subject:  subj,
		Protocol: protocol,
		Network:  network,
		Host:     host,
		Port:     port,
		Method:   method,
		URL:      rawURL,
		Path:     path,
		Headers:  headers,
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		in.DestIP = ip
	}
	if remoteAddr == "" {
		remoteAddr = pipeline.ClientAddrFromContext(ctx)
	}
	if remoteAddr != "" {
		if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
			in.ClientIP = ap.Addr()
			if e != nil && e.processLookup != nil && ap.Addr().IsLoopback() && ctx != nil {
				if la, ok := ctx.Value(http.LocalAddrContextKey).(net.Addr); ok && la != nil {
					if lap, err := netip.ParseAddrPort(la.String()); err == nil {
						if proc, ok := e.processLookup(ap, lap, "tcp"); ok {
							in.Process = proc
						}
					}
				}
			}
		}
	}
	if meta, ok := pipeline.ProcessFromContext(ctx); ok {
		in.Process = router.ProcessInfo{PID: meta.PID, Name: meta.Name, Path: meta.Path}
	}
	return in
}

func attachLazyDestIP(ctx context.Context, st *runtimeState, in router.Input) (router.Input, *netip.Addr) {
	if !in.DestIP.IsValid() && in.Host != "" {
		if ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(in.Host), "[]")); err == nil {
			in.DestIP = ip.Unmap()
		}
	}
	var resolvedIP netip.Addr
	if in.DestIP.IsValid() {
		resolvedIP = in.DestIP.Unmap()
		in.DestIP = resolvedIP
		return in, &resolvedIP
	}

	if in.ResolveDestIP != nil {
		orig := in.ResolveDestIP
		var once sync.Once
		in.ResolveDestIP = func() netip.Addr {
			once.Do(func() {
				if ip := orig(); ip.IsValid() {
					resolvedIP = ip.Unmap()
				}
			})
			return resolvedIP
		}
		return in, &resolvedIP
	}

	if st == nil || !st.needsDestIP {
		return in, &resolvedIP
	}
	if st.cfg != nil && st.cfg.Geo.ResolveForGeoIP != nil && !*st.cfg.Geo.ResolveForGeoIP {
		return in, &resolvedIP
	}

	host := strings.TrimSuffix(strings.TrimSpace(in.Host), ".")
	if host == "" {
		return in, &resolvedIP
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var once sync.Once
	resolver := st.resolver
	in.ResolveDestIP = func() netip.Addr {
		once.Do(func() {
			qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			if resolver != nil {
				if addrs, err := resolver.LookupIP(qctx, "ip", host); err == nil {
					for _, a := range addrs {
						if a.IsValid() {
							resolvedIP = a.Unmap()
							return
						}
					}
				}
				return
			}
			if addrs, err := net.DefaultResolver.LookupNetIP(qctx, "ip", host); err == nil {
				for _, a := range addrs {
					if a.IsValid() {
						resolvedIP = a.Unmap()
						return
					}
				}
			}
		})
		return resolvedIP
	}
	return in, &resolvedIP
}

func buildDynamicChain(st *runtimeState, hopNames []string, _ router.Input) (transport.Dialer, error) {
	if len(hopNames) == 0 {
		return nil, errors.New("trectacore: empty graph hop list")
	}
	if len(hopNames) == 1 {
		d, ok := st.outbounds[hopNames[0]]
		if !ok {
			return nil, fmt.Errorf("trectacore: graph outbound %q not found", hopNames[0])
		}
		return d, nil
	}
	hops := make([]chain.Hop, 0, len(hopNames))
	for _, name := range hopNames {
		d, ok := st.rawOutbounds[name]
		if !ok {
			d, ok = st.outbounds[name]
		}
		if !ok {
			return nil, fmt.Errorf("trectacore: graph hop %q not found", name)
		}
		hopCfg := st.outboundCfgs[name]
		hops = append(hops, chain.Hop{
			Addr:   extractHopAddr(hopCfg.Addr, hopCfg.Type),
			Dialer: d,
		})
	}
	c, err := chain.New(hops...)
	if err != nil {
		return nil, fmt.Errorf("trectacore: build dynamic chain: %w", err)
	}
	if st.chaos != nil {
		return wrapDialerWithChaos(st.chaos, c), nil
	}
	return c, nil
}

func newOutboundHTTPTransport(d transport.Dialer, idleTimeout time.Duration) *http.Transport {
	if idleTimeout <= 0 {
		idleTimeout = 90 * time.Second
	}
	return &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p, isPool := d.(*pool.Pool); isPool {
				subj, _ := SubjectFromContext(ctx)
				key := subj.StickyKey
				if key == "" {
					key = addr
				}
				c, _, err := p.DialWithKey(ctx, network, addr, key)
				return c, err
			}
			return d.DialContext(ctx, network, addr)
		},
		IdleConnTimeout:       idleTimeout,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
}

type nopPacketCheckDialer struct{}

func (nopPacketCheckDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, nil
}

type packetChaosDialer struct {
	transport.Dialer
	raw        transport.Dialer
	chaosCheck transport.Dialer
	pkt        transport.PacketDialer
}

func (p *packetChaosDialer) DialPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	if p.chaosCheck != nil {
		if _, err := p.chaosCheck.DialContext(ctx, "udp", addr); err != nil {
			return nil, err
		}
	}
	return p.pkt.DialPacket(ctx, addr)
}

func wrapDialerWithChaos(mw *chaos.Middleware, d transport.Dialer) transport.Dialer {
	if mw == nil {
		return d
	}
	wrapped := mw.WrapDialer(d)
	if wrapped == d {
		return d
	}
	if pd, ok := d.(transport.PacketDialer); ok {
		return &packetChaosDialer{
			Dialer:     wrapped,
			raw:        d,
			chaosCheck: mw.WrapDialer(nopPacketCheckDialer{}),
			pkt:        pd,
		}
	}
	if c, ok := d.(*chain.Chain); ok {
		return &packetChaosDialer{
			Dialer:     wrapped,
			raw:        c,
			chaosCheck: mw.WrapDialer(nopPacketCheckDialer{}),
			pkt:        chainPacketAdapter{c: c, chaosCheck: mw.WrapDialer(nopPacketCheckDialer{})},
		}
	}
	return wrapped
}

type chainPacketAdapter struct {
	c          *chain.Chain
	chaosCheck transport.Dialer
}

func (a chainPacketAdapter) DialPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	conn, err := a.c.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	if pc, ok := conn.(net.PacketConn); ok {
		return pc, nil
	}
	_ = conn.Close()
	return nil, ErrUDPUnsupported
}

func wrapRoundTripper(st *runtimeState, base http.RoundTripper) http.RoundTripper {
	rt := base
	if st.chaos != nil {
		rt = st.chaos.WrapRoundTripper(rt)
	}
	if st.vcrStore != nil && st.vcrMode != "" && st.vcrMode != vcr.ModeOff {
		rt = vcr.RoundTripper(st.vcrMode, st.vcrStore, rt)
	}
	return rt
}

type mitmPolicyRoundTripper struct {
	rt http.RoundTripper
}

func (m *mitmPolicyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := m.rt.RoundTrip(req)
	if err != nil {
		if errors.Is(err, ssrf.ErrBlocked) || errors.Is(err, router.ErrPolicyDenied) || errors.Is(err, ErrOutboundBlocked) {
			return nil, &httpStatusError{status: http.StatusForbidden, err: err}
		}
		return nil, err
	}
	return resp, nil
}

type httpStatusError struct {
	status int
	err    error
}

func (e *httpStatusError) Error() string   { return e.err.Error() }
func (e *httpStatusError) Unwrap() error   { return e.err }
func (e *httpStatusError) HTTPStatus() int { return e.status }

func expandPoolMembers(ob OutboundConfig, allOutbounds []OutboundConfig) ([]string, error) {
	if ob.Pool == nil {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(ob.Pool.Members))
	members := make([]string, 0, len(ob.Pool.Members))
	for _, m := range ob.Pool.Members {
		if m == "" {
			continue
		}
		if _, dup := seen[m]; dup {
			continue
		}
		seen[m] = struct{}{}
		members = append(members, m)
	}

	f := ob.Pool.Filter
	if f == nil {
		return members, nil
	}

	var incRe, excRe *regexp.Regexp
	var err error
	if f.IncludeRegex != "" {
		incRe, err = regexp.Compile(f.IncludeRegex)
		if err != nil {
			return nil, fmt.Errorf("invalid include_regex: %w", err)
		}
	}
	if f.ExcludeRegex != "" {
		excRe, err = regexp.Compile(f.ExcludeRegex)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude_regex: %w", err)
		}
	}

	var subPrefixes []string
	for _, s := range f.SubNames {
		s = strings.TrimSpace(s)
		if s != "" {
			subPrefixes = append(subPrefixes, "sub:"+s+":")
		}
	}

	var typeSet map[string]struct{}
	if len(f.Types) > 0 {
		typeSet = make(map[string]struct{}, len(f.Types))
		for _, t := range f.Types {
			if norm := strings.ToLower(strings.TrimSpace(t)); norm != "" {
				typeSet[norm] = struct{}{}
			}
		}
	}

	for _, cand := range allOutbounds {
		if cand.Name == ob.Name {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(cand.Type))
		if typ == "pool" || typ == "graph" || typ == "block" {
			continue
		}
		if len(subPrefixes) > 0 {
			matchedSub := false
			for _, pfx := range subPrefixes {
				if strings.HasPrefix(cand.Name, pfx) {
					matchedSub = true
					break
				}
			}
			if !matchedSub {
				continue
			}
		}
		if len(typeSet) > 0 {
			if _, ok := typeSet[typ]; !ok {
				continue
			}
		}
		if incRe != nil && !incRe.MatchString(cand.Name) {
			continue
		}
		if excRe != nil && excRe.MatchString(cand.Name) {
			continue
		}
		if _, dup := seen[cand.Name]; dup {
			continue
		}
		seen[cand.Name] = struct{}{}
		members = append(members, cand.Name)
	}

	return members, nil
}

type leasedConn struct {
	net.Conn
	release func()
}

func (c *leasedConn) Close() error { defer c.release(); return c.Conn.Close() }
func (c *leasedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type countBody struct {
	io.ReadCloser
	add    func(int64)
	finish func(error)
	once   sync.Once
}

func (b *countBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.add(int64(n))
	if err != nil && b.finish != nil {
		b.once.Do(func() { b.finish(err) })
	}
	return n, err
}
func (b *countBody) Close() error {
	err := b.ReadCloser.Close()
	if b.finish != nil {
		b.once.Do(func() {
			if err != nil {
				b.finish(err)
			} else {
				b.finish(io.ErrUnexpectedEOF)
			}
		})
	}
	return err
}

// LiveDNSResolver follows reloads, falling back to the system resolver.
func (e *Engine) LiveDNSResolver() dns.Resolver { return liveResolver{e} }

type liveResolver struct{ engine *Engine }

func (l liveResolver) LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if r := l.engine.DNSResolver(); r != nil {
		return r.LookupIP(ctx, network, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

func (e *Engine) SubscribeEventsMeasured(ctx context.Context, size int) (<-chan pipeline.TrafficEvent, func() uint64) {
	return e.hub.SubscribeMeasured(ctx, size)
}
