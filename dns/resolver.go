// Package dns implements a pure-stdlib split-DNS resolver supporting UDP, TCP,
// DNS-over-TLS (DoT), DNS-over-HTTPS (DoH RFC 8484), and system resolution,
// with TTL caching and singleflight query deduplication.
package dns

import (
	"bytes"
	"container/heap"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	qtypeA    uint16 = 1
	qtypeAAAA uint16 = 28
	qclassIN  uint16 = 1

	defaultQueryTimeout    = 5 * time.Second
	defaultMinTTL          = 1 * time.Second
	defaultMaxTTL          = 1 * time.Hour
	defaultNegativeTTL     = 10 * time.Second
	defaultPerDomainWindow = 1 * time.Minute
	maxUDPMessageSize      = 4096
	maxDNSNameJumps        = 64
	maxDNSCacheEntries     = 8192
)

var dnsUDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxUDPMessageSize)
		return &b
	},
}

var (
	// ErrInvalidHost is returned when a host name is empty or malformed.
	ErrInvalidHost = errors.New("dns: invalid host")
	// ErrUnsupportedNetwork is returned for networks other than ip, ip4, ip6.
	ErrUnsupportedNetwork = errors.New("dns: unsupported network")
	// ErrNoUpstreams is returned when no upstream resolvers are configured.
	ErrNoUpstreams = errors.New("dns: no upstreams configured")
	// ErrNameNotFound is returned when DNS responds with NXDOMAIN or no records.
	ErrNameNotFound = errors.New("dns: name not found")
	// ErrRateLimited is returned when a domain exceeds its per-window query budget.
	ErrRateLimited = errors.New("dns: per-domain query budget exceeded")
)

// Resolver resolves hostnames to IP addresses.
type Resolver interface {
	LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Rule routes queries for hosts matching DomainSuffix to specific Upstreams.
type Rule struct {
	DomainSuffix string
	Upstreams    []string
}

// Config configures a SplitResolver.
type Config struct {
	DefaultUpstreams    []string
	Rules               []Rule
	MinTTL              time.Duration
	MaxTTL              time.Duration
	NegativeTTL         time.Duration
	MaxCacheEntries     int
	PerDomainMaxQueries int
	PerDomainWindow     time.Duration
	QueryTimeout        time.Duration
	DoHUseGET           bool
	Dialer              func(ctx context.Context, network, addr string) (net.Conn, error)
	TLSConfig           *tls.Config
	HTTPClient          *http.Client
	Now                 func() time.Time
	OnResolvedIP        func(domain string, ip netip.Addr) error
}

type normalizedRule struct {
	suffix    string
	upstreams []string
}

type cacheEntry struct {
	index     int
	key       string
	addrs     []netip.Addr
	expiresAt time.Time
	negative  bool
	negErr    error
}

type domainBudget struct {
	windowStart time.Time
	count       int
}

type flightCall struct {
	done chan struct{}
	val  lookupResult
	err  error
}

type lookupResult struct {
	addrs []netip.Addr
	ttl   time.Duration
}

// SplitResolver routes DNS lookups by domain suffix to configured upstreams,
// caches responses by TTL, and deduplicates concurrent identical queries.
type SplitResolver struct {
	defaultUpstreams    []string
	rules               []normalizedRule
	minTTL              time.Duration
	maxTTL              time.Duration
	negativeTTL         time.Duration
	maxCacheEntries     int
	perDomainMaxQueries int
	perDomainWindow     time.Duration
	queryTimeout        time.Duration
	dohUseGET           bool
	dialer              func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsConfig           *tls.Config
	httpClient          *http.Client
	now                 func() time.Time
	onResolvedIP        func(domain string, ip netip.Addr) error

	expiry  expiryHeap
	cacheMu sync.RWMutex
	cache   map[string]*list.Element
	lru     *list.List

	budgetMu sync.Mutex
	budgets  map[string]domainBudget

	flightMu sync.Mutex
	flights  map[string]*flightCall
}

// NewSplitResolver constructs a SplitResolver from cfg.
func NewSplitResolver(cfg Config) (*SplitResolver, error) {
	defaults := normalizeUpstreams(cfg.DefaultUpstreams)
	if len(defaults) == 0 {
		defaults = []string{"system"}
	}

	var rules []normalizedRule
	for _, r := range cfg.Rules {
		suffix := normalizeDomain(r.DomainSuffix)
		if suffix == "" {
			return nil, fmt.Errorf("dns: empty domain_suffix in rule")
		}
		ups := normalizeUpstreams(r.Upstreams)
		if len(ups) == 0 {
			return nil, fmt.Errorf("dns: rule for %q has no upstreams", suffix)
		}
		rules = append(rules, normalizedRule{
			suffix:    suffix,
			upstreams: ups,
		})
	}

	minTTL := cfg.MinTTL
	if minTTL <= 0 {
		minTTL = defaultMinTTL
	}
	maxTTL := cfg.MaxTTL
	if maxTTL <= 0 {
		maxTTL = defaultMaxTTL
	}
	if maxTTL < minTTL {
		maxTTL = minTTL
	}

	queryTimeout := cfg.QueryTimeout
	if queryTimeout <= 0 {
		queryTimeout = defaultQueryTimeout
	}

	dialer := cfg.Dialer
	if dialer == nil {
		nd := &net.Dialer{Timeout: queryTimeout}
		dialer = nd.DialContext
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		tr := &http.Transport{
			DialContext:     dialer,
			TLSClientConfig: cfg.TLSConfig,
		}
		httpClient = &http.Client{
			Transport: tr,
			Timeout:   queryTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	negativeTTL := cfg.NegativeTTL
	if negativeTTL <= 0 {
		negativeTTL = defaultNegativeTTL
	}
	maxCacheEntries := cfg.MaxCacheEntries
	if maxCacheEntries <= 0 {
		maxCacheEntries = maxDNSCacheEntries
	}
	perDomainWindow := cfg.PerDomainWindow
	if cfg.PerDomainMaxQueries > 0 && perDomainWindow <= 0 {
		perDomainWindow = defaultPerDomainWindow
	}

	return &SplitResolver{
		defaultUpstreams:    defaults,
		rules:               rules,
		minTTL:              minTTL,
		maxTTL:              maxTTL,
		negativeTTL:         negativeTTL,
		maxCacheEntries:     maxCacheEntries,
		perDomainMaxQueries: cfg.PerDomainMaxQueries,
		perDomainWindow:     perDomainWindow,
		queryTimeout:        queryTimeout,
		dohUseGET:           cfg.DoHUseGET,
		dialer:              dialer,
		tlsConfig:           cfg.TLSConfig,
		httpClient:          httpClient,
		now:                 nowFn,
		onResolvedIP:        cfg.OnResolvedIP,
		cache:               make(map[string]*list.Element),
		lru:                 list.New(),
		budgets:             make(map[string]domainBudget),
		flights:             make(map[string]*flightCall),
	}, nil
}

// LookupIP resolves host for network ("ip", "ip4", or "ip6").
func (r *SplitResolver) LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	network = strings.ToLower(strings.TrimSpace(network))
	switch network {
	case "ip", "ip4", "ip6":
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedNetwork, network)
	}

	cleanHost := normalizeDomain(host)
	if cleanHost == "" {
		return nil, ErrInvalidHost
	}

	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		ip = ip.Unmap()
		if matchesNetwork(ip, network) {
			if r.onResolvedIP != nil {
				if err := r.onResolvedIP(cleanHost, ip); err != nil {
					return nil, err
				}
			}
			return []netip.Addr{ip}, nil
		}
		return nil, fmt.Errorf("%w: %s for %s", ErrNameNotFound, cleanHost, network)
	}

	cacheKey := network + "\x00" + cleanHost
	if addrs, negErr, ok := r.getCached(cacheKey); ok {
		if negErr != nil {
			return nil, negErr
		}
		return addrs, nil
	}

	res, err := r.doSingleflight(ctx, cacheKey, func(flightCtx context.Context) (lookupResult, error) {
		if addrs, negErr, ok := r.getCached(cacheKey); ok {
			if negErr != nil {
				return lookupResult{}, negErr
			}
			return lookupResult{addrs: addrs}, nil
		}
		if !r.allowDomainQuery(cleanHost) {
			return lookupResult{}, fmt.Errorf("%w: %s", ErrRateLimited, cleanHost)
		}
		upstreams := r.selectUpstreams(cleanHost)
		lr, err := r.resolveWithUpstreams(flightCtx, network, cleanHost, upstreams)
		if err != nil {
			if errors.Is(err, ErrNameNotFound) && r.negativeTTL > 0 {
				r.putNegativeCached(cacheKey, err, r.negativeTTL)
			}
			return lookupResult{}, err
		}
		if len(lr.addrs) == 0 {
			nfErr := fmt.Errorf("%w: %s", ErrNameNotFound, cleanHost)
			if r.negativeTTL > 0 {
				r.putNegativeCached(cacheKey, nfErr, r.negativeTTL)
			}
			return lookupResult{}, nfErr
		}
		if r.onResolvedIP != nil {
			for _, ip := range lr.addrs {
				if err := r.onResolvedIP(cleanHost, ip); err != nil {
					return lookupResult{}, err
				}
			}
		}
		r.putCached(cacheKey, lr.addrs, lr.ttl)
		return lr, nil
	})
	if err != nil {
		return nil, err
	}
	return append([]netip.Addr(nil), res.addrs...), nil
}

func (r *SplitResolver) doSingleflight(ctx context.Context, key string, fn func(context.Context) (lookupResult, error)) (lookupResult, error) {
	r.flightMu.Lock()
	if call, ok := r.flights[key]; ok {
		r.flightMu.Unlock()
		select {
		case <-call.done:
			return call.val, call.err
		case <-ctx.Done():
			return lookupResult{}, ctx.Err()
		}
	}
	call := &flightCall{done: make(chan struct{})}
	r.flights[key] = call
	r.flightMu.Unlock()

	go func() {
		flightCtx, cancel := context.WithTimeout(context.Background(), r.queryTimeout)
		defer cancel()

		val, err := fn(flightCtx)
		call.val = val
		call.err = err
		close(call.done)

		r.flightMu.Lock()
		delete(r.flights, key)
		r.flightMu.Unlock()
	}()

	select {
	case <-call.done:
		return call.val, call.err
	case <-ctx.Done():
		return lookupResult{}, ctx.Err()
	}
}

func (r *SplitResolver) allowDomainQuery(domain string) bool {
	if r.perDomainMaxQueries <= 0 {
		return true
	}
	now := r.now()
	r.budgetMu.Lock()
	defer r.budgetMu.Unlock()

	b, ok := r.budgets[domain]
	if !ok || !now.Before(b.windowStart.Add(r.perDomainWindow)) {
		if len(r.budgets) >= r.maxCacheEntries {
			for k, v := range r.budgets {
				if !now.Before(v.windowStart.Add(r.perDomainWindow)) {
					delete(r.budgets, k)
				}
			}
		}
		r.budgets[domain] = domainBudget{windowStart: now, count: 1}
		return true
	}
	if b.count >= r.perDomainMaxQueries {
		return false
	}
	b.count++
	r.budgets[domain] = b
	return true
}

func (r *SplitResolver) getCached(key string) ([]netip.Addr, error, bool) {
	now := r.now()
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()

	elem, ok := r.cache[key]
	if !ok {
		return nil, nil, false
	}
	entry := elem.Value.(*cacheEntry)
	if !now.Before(entry.expiresAt) {
		heap.Remove(&r.expiry, entry.index)
		r.lru.Remove(elem)
		delete(r.cache, key)
		return nil, nil, false
	}
	r.lru.MoveToFront(elem)
	if entry.negative {
		return nil, entry.negErr, true
	}
	return append([]netip.Addr(nil), entry.addrs...), nil, true
}

func (r *SplitResolver) putCached(key string, addrs []netip.Addr, ttl time.Duration) {
	if ttl < r.minTTL {
		ttl = r.minTTL
	}
	if ttl > r.maxTTL {
		ttl = r.maxTTL
	}
	r.putCacheEntry(key, &cacheEntry{
		key:       key,
		addrs:     append([]netip.Addr(nil), addrs...),
		expiresAt: r.now().Add(ttl),
	})
}

func (r *SplitResolver) putNegativeCached(key string, err error, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	r.putCacheEntry(key, &cacheEntry{
		key:       key,
		expiresAt: r.now().Add(ttl),
		negative:  true,
		negErr:    err,
	})
}

func (r *SplitResolver) putCacheEntry(key string, entry *cacheEntry) {
	now := r.now()
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()

	if elem, ok := r.cache[key]; ok {
		entry.index = elem.Value.(*cacheEntry).index
		r.expiry[entry.index] = entry
		heap.Fix(&r.expiry, entry.index)
		elem.Value = entry
		r.lru.MoveToFront(elem)
		return
	}

	heap.Push(&r.expiry, entry)
	elem := r.lru.PushFront(entry)
	r.cache[key] = elem

	if r.lru.Len() > r.maxCacheEntries {
		// Prefer an expired entry even when it was recently accessed.
		victim := r.expiry[0]
		if now.Before(victim.expiresAt) {
			victim = r.lru.Back().Value.(*cacheEntry)
		}
		heap.Remove(&r.expiry, victim.index)
		r.lru.Remove(r.cache[victim.key])
		delete(r.cache, victim.key)
	}
}

type expiryHeap []*cacheEntry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expiresAt.Before(h[j].expiresAt) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *expiryHeap) Push(v any)        { e := v.(*cacheEntry); e.index = len(*h); *h = append(*h, e) }
func (h *expiryHeap) Pop() any {
	a := *h
	i := len(a) - 1
	v := a[i]
	a[i] = nil
	*h = a[:i]
	return v
}

func (r *SplitResolver) selectUpstreams(host string) []string {
	var bestLen int
	var best []string
	for _, rule := range r.rules {
		if host == rule.suffix || strings.HasSuffix(host, "."+rule.suffix) {
			if len(rule.suffix) > bestLen {
				bestLen = len(rule.suffix)
				best = rule.upstreams
			}
		}
	}
	if len(best) > 0 {
		return best
	}
	return r.defaultUpstreams
}

func (r *SplitResolver) resolveWithUpstreams(ctx context.Context, network, host string, upstreams []string) (lookupResult, error) {
	if len(upstreams) == 0 {
		return lookupResult{}, ErrNoUpstreams
	}
	var lastErr error
	for i, up := range upstreams {
		budget := r.queryTimeout
		if deadline, ok := ctx.Deadline(); ok {
			budget = time.Until(deadline) / time.Duration(len(upstreams)-i)
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		lr, err := r.queryUpstream(attempt, network, host, up)
		cancel()
		if err == nil && len(lr.addrs) > 0 {
			return lr, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr != nil {
		return lookupResult{}, lastErr
	}
	return lookupResult{}, fmt.Errorf("%w: %s", ErrNameNotFound, host)
}

func (r *SplitResolver) queryUpstream(ctx context.Context, network, host, upstream string) (lookupResult, error) {
	if strings.EqualFold(upstream, "system") {
		qctx, cancel := context.WithTimeout(ctx, r.queryTimeout)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupNetIP(qctx, network, host)
		if err != nil {
			return lookupResult{}, err
		}
		out := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			a = a.Unmap()
			if matchesNetwork(a, network) {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			return lookupResult{}, fmt.Errorf("%w: %s", ErrNameNotFound, host)
		}
		return lookupResult{addrs: out, ttl: r.minTTL}, nil
	}

	var qtypes []uint16
	switch network {
	case "ip4":
		qtypes = []uint16{qtypeA}
	case "ip6":
		qtypes = []uint16{qtypeAAAA}
	case "ip":
		qtypes = []uint16{qtypeA, qtypeAAAA}
	}

	var (
		allAddrs []netip.Addr
		minTTL   time.Duration
		haveTTL  bool
		firstErr error
	)

	if len(qtypes) == 1 {
		addrs, ttl, err := r.querySingleType(ctx, host, qtypes[0], upstream)
		if err != nil {
			return lookupResult{}, err
		}
		if len(addrs) == 0 {
			return lookupResult{}, fmt.Errorf("%w: %s", ErrNameNotFound, host)
		}
		return lookupResult{addrs: addrs, ttl: ttl}, nil
	}

	type typeRes struct {
		addrs []netip.Addr
		ttl   time.Duration
		err   error
	}
	results := make([]typeRes, len(qtypes))
	var wg sync.WaitGroup
	for i, qt := range qtypes {
		wg.Add(1)
		go func(idx int, qtype uint16) {
			defer wg.Done()
			addrs, ttl, err := r.querySingleType(ctx, host, qtype, upstream)
			results[idx] = typeRes{addrs: addrs, ttl: ttl, err: err}
		}(i, qt)
	}
	wg.Wait()

	for _, res := range results {
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		if len(res.addrs) > 0 {
			allAddrs = append(allAddrs, res.addrs...)
			if !haveTTL || res.ttl < minTTL {
				minTTL = res.ttl
				haveTTL = true
			}
		}
	}

	if len(allAddrs) == 0 {
		if firstErr != nil {
			return lookupResult{}, firstErr
		}
		return lookupResult{}, fmt.Errorf("%w: %s", ErrNameNotFound, host)
	}
	return lookupResult{addrs: allAddrs, ttl: minTTL}, nil
}

func (r *SplitResolver) querySingleType(ctx context.Context, host string, qtype uint16, upstream string) ([]netip.Addr, time.Duration, error) {
	id, query, err := buildDNSQuery(host, qtype)
	if err != nil {
		return nil, 0, err
	}

	qctx, cancel := context.WithTimeout(ctx, r.queryTimeout)
	defer cancel()

	u, err := url.Parse(upstream)
	if err != nil {
		return nil, 0, fmt.Errorf("dns: invalid upstream %q: %w", upstream, err)
	}

	var resp []byte
	switch strings.ToLower(u.Scheme) {
	case "udp":
		addr := ensurePort(u.Host, "53")
		resp, err = r.exchangeUDP(qctx, addr, query)
		if err == nil && len(resp) >= 12 && binary.BigEndian.Uint16(resp) == id && resp[2]&2 != 0 {
			resp, err = r.exchangeTCP(qctx, addr, query)
		}
	case "tcp":
		addr := ensurePort(u.Host, "53")
		resp, err = r.exchangeTCP(qctx, addr, query)
	case "tls":
		addr := ensurePort(u.Host, "853")
		resp, err = r.exchangeTLS(qctx, addr, u.Hostname(), query)
	case "https":
		resp, err = r.exchangeDoH(qctx, upstream, query)
	default:
		return nil, 0, fmt.Errorf("dns: unsupported upstream scheme %q", u.Scheme)
	}
	if err != nil {
		return nil, 0, err
	}

	return parseDNSResponse(resp, id, qtype)
}

func (r *SplitResolver) exchangeUDP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	conn, err := r.dialer(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	bp := dnsUDPBufPool.Get().(*[]byte)
	n, err := conn.Read(*bp)
	if err != nil {
		dnsUDPBufPool.Put(bp)
		return nil, err
	}
	resp := make([]byte, n)
	copy(resp, (*bp)[:n])
	dnsUDPBufPool.Put(bp)
	return resp, nil
}

func (r *SplitResolver) exchangeTCP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	conn, err := r.dialer(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	return exchangeLengthPrefixed(ctx, conn, query)
}

func (r *SplitResolver) exchangeTLS(ctx context.Context, addr, serverName string, query []byte) ([]byte, error) {
	rawConn, err := r.dialer(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	var tlsCfg *tls.Config
	if r.tlsConfig != nil {
		tlsCfg = r.tlsConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}
	if tlsCfg.ServerName == "" && serverName != "" {
		tlsCfg.ServerName = serverName
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	defer tlsConn.Close()

	return exchangeLengthPrefixed(ctx, tlsConn, query)
}

func exchangeLengthPrefixed(ctx context.Context, conn net.Conn, query []byte) ([]byte, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if len(query) > 65535 {
		return nil, errors.New("dns: query too large")
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)

	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return nil, errors.New("dns: truncated tcp response")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (r *SplitResolver) exchangeDoH(ctx context.Context, endpoint string, query []byte) ([]byte, error) {
	var req *http.Request
	var err error
	if r.dohUseGET {
		encoded := base64.RawURLEncoding.EncodeToString(query)
		u, parseErr := url.Parse(endpoint)
		if parseErr != nil {
			return nil, parseErr
		}
		q := u.Query()
		q.Set("dns", encoded)
		u.RawQuery = q.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(query))
		if err == nil {
			req.Header.Set("Content-Type", "application/dns-message")
		}
	}
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dns: doh status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	return body, nil
}

func buildDNSQuery(host string, qtype uint16) (uint16, []byte, error) {
	var idBuf [2]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return 0, nil, err
	}
	id := binary.BigEndian.Uint16(idBuf[:])

	encodedName, err := encodeDNSName(host)
	if err != nil {
		return 0, nil, err
	}

	msg := make([]byte, 12+len(encodedName)+4)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // RD = 1
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT = 1
	copy(msg[12:], encodedName)
	off := 12 + len(encodedName)
	binary.BigEndian.PutUint16(msg[off:off+2], qtype)
	binary.BigEndian.PutUint16(msg[off+2:off+4], qclassIN)
	return id, msg, nil
}

func encodeDNSName(host string) ([]byte, error) {
	host = normalizeDomain(host)
	if host == "" || len(host) > 253 {
		return nil, ErrInvalidHost
	}
	labels := strings.Split(host, ".")
	var buf bytes.Buffer
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, ErrInvalidHost
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	return buf.Bytes(), nil
}

func parseDNSResponse(msg []byte, expectedID, wantType uint16) ([]netip.Addr, time.Duration, error) {
	if len(msg) < 12 {
		return nil, 0, errors.New("dns: short response header")
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	if id != expectedID {
		return nil, 0, fmt.Errorf("dns: response id mismatch: got %d want %d", id, expectedID)
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, 0, errors.New("dns: packet is not a response")
	}
	rcode := flags & 0x000F
	if rcode == 3 {
		return nil, 0, ErrNameNotFound
	}
	if rcode != 0 {
		return nil, 0, fmt.Errorf("dns: server returned rcode %d", rcode)
	}

	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	for i := 0; i < qdCount; i++ {
		var err error
		_, off, err = readDNSName(msg, off)
		if err != nil {
			return nil, 0, err
		}
		if off+4 > len(msg) {
			return nil, 0, errors.New("dns: truncated question")
		}
		off += 4
	}

	var (
		addrs   []netip.Addr
		minTTL  time.Duration
		haveTTL bool
	)
	for i := 0; i < anCount; i++ {
		var err error
		_, off, err = readDNSName(msg, off)
		if err != nil {
			return nil, 0, err
		}
		if off+10 > len(msg) {
			return nil, 0, errors.New("dns: truncated answer rr")
		}
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		rrClass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		ttlSec := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdLen > len(msg) {
			return nil, 0, errors.New("dns: truncated rdata")
		}
		rdata := msg[off : off+rdLen]
		off += rdLen

		if rrClass != qclassIN || rrType != wantType {
			continue
		}
		switch rrType {
		case qtypeA:
			if rdLen == 4 {
				var b [4]byte
				copy(b[:], rdata)
				addrs = append(addrs, netip.AddrFrom4(b))
				ttl := time.Duration(ttlSec) * time.Second
				if !haveTTL || ttl < minTTL {
					minTTL = ttl
					haveTTL = true
				}
			}
		case qtypeAAAA:
			if rdLen == 16 {
				var b [16]byte
				copy(b[:], rdata)
				addrs = append(addrs, netip.AddrFrom16(b))
				ttl := time.Duration(ttlSec) * time.Second
				if !haveTTL || ttl < minTTL {
					minTTL = ttl
					haveTTL = true
				}
			}
		}
	}

	return addrs, minTTL, nil
}

func readDNSName(msg []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, errors.New("dns: name offset out of range")
	}

	var labels []string
	cur := offset
	nextOffset := -1
	jumps := 0

	for {
		if cur >= len(msg) {
			return "", 0, errors.New("dns: truncated name")
		}
		length := int(msg[cur])
		if length == 0 {
			if nextOffset == -1 {
				nextOffset = cur + 1
			}
			break
		}
		if length&0xC0 == 0xC0 {
			if cur+1 >= len(msg) {
				return "", 0, errors.New("dns: truncated compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if ptr >= len(msg) {
				return "", 0, errors.New("dns: compression pointer out of range")
			}
			if nextOffset == -1 {
				nextOffset = cur + 2
			}
			cur = ptr
			jumps++
			if jumps > maxDNSNameJumps {
				return "", 0, errors.New("dns: compression pointer loop")
			}
			continue
		}
		if length&0xC0 != 0 {
			return "", 0, errors.New("dns: invalid label type")
		}
		cur++
		if cur+length > len(msg) {
			return "", 0, errors.New("dns: truncated label")
		}
		labels = append(labels, string(msg[cur:cur+length]))
		cur += length
	}

	return strings.Join(labels, "."), nextOffset, nil
}

func normalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	return s
}

func normalizeUpstreams(in []string) []string {
	var out []string
	for _, u := range in {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if !strings.EqualFold(u, "system") && !strings.Contains(u, "://") {
			u = "udp://" + u
		}
		out = append(out, u)
	}
	return out
}

func ensurePort(hostPort, defaultPort string) string {
	if _, _, err := net.SplitHostPort(hostPort); err == nil {
		return hostPort
	}
	return net.JoinHostPort(strings.Trim(hostPort, "[]"), defaultPort)
}

func matchesNetwork(ip netip.Addr, network string) bool {
	switch network {
	case "ip":
		return true
	case "ip4":
		return ip.Is4()
	case "ip6":
		return ip.Is6()
	default:
		return false
	}
}
