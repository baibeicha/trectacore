// Package router evaluates zero-trust subject egress policies and routes
// outbound requests to named transports, proxy pools, or multi-hop DAG graphs.
package router

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/baibeicha/trectacore/geo"
	"github.com/baibeicha/trectacore/pipeline"
)

const maxGraphDepth = 64

// ErrPolicyDenied is returned when a request violates a Subject's egress policy.
var ErrPolicyDenied = errors.New("router: access denied by egress policy")

// PortRange represents an inclusive TCP/UDP port range [Min, Max].
type PortRange struct {
	Min uint16
	Max uint16
}

// SubjectPolicy defines zero-trust restrictions for a specific caller Subject ID.
type SubjectPolicy struct {
	ID           string
	AllowDomains []string
	AllowPorts   []uint16
	AllowMethods []string
}

// RuleSpec pairs matching predicates with a target outbound name and optional
// next DAG node transition.
type RuleSpec struct {
	Subjects       []string
	SubjectTags    map[string]string
	Protocols      []string
	Networks       []string
	ExactDomains   []string
	DomainSuffix   []string
	DomainKeywords []string
	DomainRegex    []string
	GeoIP          []string
	GeoSite        []string
	DestCIDRs      []string
	ClientCIDRs    []string
	Ports          []uint16
	PortRanges     []PortRange
	Methods        []string
	URLRegex       []string
	PathPrefixes   []string
	Headers        map[string]string
	QueryParams    map[string]string
	ProcessNames   []string
	ProcessPaths   []string
	AllOf          []RuleSpec
	AnyOf          []RuleSpec
	Not            *RuleSpec
	Outbound       string
	Next           string

	compiled *compiledRule
}

// ProcessInfo describes the OS process owning a network socket.
type ProcessInfo struct {
	PID  uint32
	Name string
	Path string
}

// Input holds normalized attributes used for authorization and routing.
type Input struct {
	Subject       pipeline.Subject
	Host          string
	Port          uint16
	Method        string
	Protocol      string
	Network       string
	DestIP        netip.Addr
	ResolveDestIP func() netip.Addr `json:"-" yaml:"-"`
	URL           string
	Path          string
	Headers       http.Header
	ClientIP      netip.Addr
	Process       ProcessInfo
}

// GraphNode represents a single routing decision node in a routing DAG.
type GraphNode struct {
	Name    string
	Rules   []RuleSpec
	Default string
	Next    string
}

// Graph evaluates a directed acyclic graph of GraphNodes to resolve an ordered
// list of outbound hops.
type Graph struct {
	Entry       string
	Nodes       map[string]GraphNode
	Geo         geo.Matcher
	geo         atomic.Pointer[geoHolder]
	compileOnce sync.Once
}

// SetGeoMatcher attaches or replaces the geo.Matcher used when evaluating GeoIP
// and GeoSite predicates inside g.
func (g *Graph) SetGeoMatcher(m geo.Matcher) {
	if g == nil {
		return
	}
	if m == nil {
		g.geo.Store(nil)
		return
	}
	g.geo.Store(&geoHolder{m: m})
}

func (g *Graph) geoMatcher() geo.Matcher {
	if g == nil {
		return nil
	}
	if h := g.geo.Load(); h != nil {
		return h.m
	}
	return g.Geo
}

// NeedsDestIP reports whether any rule in g references dest_cidrs or geoip.
func (g *Graph) NeedsDestIP() bool {
	if g == nil {
		return false
	}
	for _, node := range g.Nodes {
		for i := range node.Rules {
			if ruleNeedsDestIP(node.Rules[i].compiled, &node.Rules[i]) {
				return true
			}
		}
	}
	return false
}

// Compile pre-compiles all node routing rules in g so subsequent Resolve calls
// avoid per-request regex and CIDR compilation. Safe to call concurrently.
func (g *Graph) Compile() {
	if g == nil {
		return
	}
	g.compileOnce.Do(func() {
		for name, node := range g.Nodes {
			if len(node.Rules) == 0 {
				continue
			}
			compiledRules := make([]RuleSpec, len(node.Rules))
			for i := range node.Rules {
				r := node.Rules[i]
				r.compiled = compileRule(r)
				compiledRules[i] = r
			}
			node.Rules = compiledRules
			g.Nodes[name] = node
		}
	})
}

type geoHolder struct {
	m geo.Matcher
}

// Router performs fast, immutable policy authorization and rule matching.
type Router struct {
	subjects        map[string]SubjectPolicy
	rules           []RuleSpec
	defaultOutbound string
	geo             atomic.Pointer[geoHolder]
}

type compiledKV struct {
	key   string
	exact string
	re    *regexp.Regexp
}

type compiledPathPat struct {
	wildcard string
	re       *regexp.Regexp
}

type compiledRule struct {
	invalid        bool
	subjects       []string
	subjectTags    map[string]string
	protocols      []string
	networks       []string
	exactDomains   []string
	domainSuffix   []string
	domainKeywords []string
	domainRegex    []*regexp.Regexp
	geoIP          []string
	geoSite        []string
	destCIDRs      []netip.Prefix
	clientCIDRs    []netip.Prefix
	ports          []uint16
	portRanges     []PortRange
	methods        []string
	urlRegex       []*regexp.Regexp
	pathPrefixes   []string
	headers        []compiledKV
	queryParams    []compiledKV
	processNames   []string
	processPaths   []compiledPathPat
	allOf          []*compiledRule
	anyOf          []*compiledRule
	not            *compiledRule
}

// New compiles subject policies and route rules into an immutable Router.
func New(subjects []SubjectPolicy, rules []RuleSpec, defaultOutbound string) *Router {
	return NewWithGeo(subjects, rules, defaultOutbound, nil)
}

// NewWithGeo compiles subject policies and route rules into an immutable Router
// backed by geoMatcher for GeoIP and GeoSite predicates.
func NewWithGeo(subjects []SubjectPolicy, rules []RuleSpec, defaultOutbound string, geoMatcher geo.Matcher) *Router {
	if defaultOutbound == "" {
		defaultOutbound = "direct"
	}
	subjMap := make(map[string]SubjectPolicy, len(subjects))
	for _, s := range subjects {
		p := SubjectPolicy{
			ID:           s.ID,
			AllowDomains: normalizePatterns(s.AllowDomains),
			AllowPorts:   slices.Clone(s.AllowPorts),
			AllowMethods: normalizeUpper(s.AllowMethods),
		}
		subjMap[s.ID] = p
	}

	compiled := make([]RuleSpec, len(rules))
	for i, r := range rules {
		cr := compileRule(r)
		rCopy := r
		rCopy.Subjects = slices.Clone(r.Subjects)
		rCopy.SubjectTags = maps.Clone(r.SubjectTags)
		rCopy.Protocols = normalizeLower(r.Protocols)
		rCopy.Networks = normalizeLower(r.Networks)
		rCopy.ExactDomains = normalizeLower(r.ExactDomains)
		rCopy.DomainSuffix = normalizePatterns(r.DomainSuffix)
		rCopy.GeoIP = normalizeSimpleLower(r.GeoIP)
		rCopy.GeoSite = normalizeSimpleLower(r.GeoSite)
		rCopy.Ports = slices.Clone(r.Ports)
		rCopy.PortRanges = slices.Clone(r.PortRanges)
		rCopy.Methods = normalizeUpper(r.Methods)
		rCopy.compiled = cr
		compiled[i] = rCopy
	}

	r := &Router{
		subjects:        subjMap,
		rules:           compiled,
		defaultOutbound: defaultOutbound,
	}
	r.SetGeoMatcher(geoMatcher)
	return r
}

// SetGeoMatcher attaches or replaces the geo.Matcher used by r.
func (r *Router) SetGeoMatcher(m geo.Matcher) {
	if r == nil {
		return
	}
	if m == nil {
		r.geo.Store(nil)
		return
	}
	r.geo.Store(&geoHolder{m: m})
}

func (r *Router) geoMatcher() geo.Matcher {
	if r == nil {
		return nil
	}
	if h := r.geo.Load(); h != nil {
		return h.m
	}
	return nil
}

// NeedsDestIP reports whether any rule in r requires a destination IP
// (via dest_cidrs or geoip predicates, including inside logical combinators).
func (r *Router) NeedsDestIP() bool {
	if r == nil {
		return false
	}
	for i := range r.rules {
		if ruleNeedsDestIP(r.rules[i].compiled, &r.rules[i]) {
			return true
		}
	}
	return false
}

func ruleNeedsDestIP(cr *compiledRule, r *RuleSpec) bool {
	if cr != nil {
		if len(cr.destCIDRs) > 0 || len(cr.geoIP) > 0 {
			return true
		}
		for _, sub := range cr.allOf {
			if ruleNeedsDestIP(sub, nil) {
				return true
			}
		}
		for _, sub := range cr.anyOf {
			if ruleNeedsDestIP(sub, nil) {
				return true
			}
		}
		if cr.not != nil && ruleNeedsDestIP(cr.not, nil) {
			return true
		}
		return false
	}
	if r == nil {
		return false
	}
	if len(r.DestCIDRs) > 0 || len(r.GeoIP) > 0 {
		return true
	}
	for i := range r.AllOf {
		if ruleNeedsDestIP(nil, &r.AllOf[i]) {
			return true
		}
	}
	for i := range r.AnyOf {
		if ruleNeedsDestIP(nil, &r.AnyOf[i]) {
			return true
		}
	}
	if r.Not != nil && ruleNeedsDestIP(nil, r.Not) {
		return true
	}
	return false
}

func compileRule(r RuleSpec) *compiledRule {
	if r.compiled != nil {
		return r.compiled
	}
	if r.Validate() != nil {
		return &compiledRule{invalid: true}
	}
	cr := &compiledRule{
		subjects:       slices.Clone(r.Subjects),
		subjectTags:    maps.Clone(r.SubjectTags),
		protocols:      normalizeSimpleLower(r.Protocols),
		networks:       normalizeSimpleLower(r.Networks),
		exactDomains:   normalizeLower(r.ExactDomains),
		domainSuffix:   normalizePatterns(r.DomainSuffix),
		domainKeywords: normalizeSimpleLower(r.DomainKeywords),
		domainRegex:    compileRegexes(r.DomainRegex),
		geoIP:          normalizeSimpleLower(r.GeoIP),
		geoSite:        normalizeSimpleLower(r.GeoSite),
		destCIDRs:      compileCIDRs(r.DestCIDRs),
		clientCIDRs:    compileCIDRs(r.ClientCIDRs),
		ports:          slices.Clone(r.Ports),
		portRanges:     slices.Clone(r.PortRanges),
		methods:        normalizeUpper(r.Methods),
		urlRegex:       compileRegexes(r.URLRegex),
		pathPrefixes:   slices.Clone(r.PathPrefixes),
		headers:        compileKVMap(r.Headers),
		queryParams:    compileKVMap(r.QueryParams),
		processNames:   normalizeSimpleLower(r.ProcessNames),
		processPaths:   compilePathPatterns(r.ProcessPaths),
	}
	if len(r.AllOf) > 0 {
		cr.allOf = make([]*compiledRule, len(r.AllOf))
		for i, sub := range r.AllOf {
			cr.allOf[i] = compileRule(sub)
		}
	}
	if len(r.AnyOf) > 0 {
		cr.anyOf = make([]*compiledRule, len(r.AnyOf))
		for i, sub := range r.AnyOf {
			cr.anyOf[i] = compileRule(sub)
		}
	}
	if r.Not != nil {
		cr.not = compileRule(*r.Not)
	}
	return cr
}

// Authorize checks whether the caller's Subject policy permits the destination host, port, and method.
func (r *Router) Authorize(in Input) error {
	if r == nil || in.Subject.ID == "" {
		return nil
	}
	policy, ok := r.subjects[in.Subject.ID]
	if !ok {
		return nil
	}

	host := normalizeHost(in.Host)
	if len(policy.AllowDomains) > 0 {
		allowed := false
		for _, pat := range policy.AllowDomains {
			if matchDomainPattern(host, pat) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("%w: subject %q cannot access domain %q", ErrPolicyDenied, in.Subject.ID, host)
		}
	}

	if len(policy.AllowPorts) > 0 && in.Port != 0 && !slices.Contains(policy.AllowPorts, in.Port) {
		return fmt.Errorf("%w: subject %q cannot access port %d", ErrPolicyDenied, in.Subject.ID, in.Port)
	}

	if len(policy.AllowMethods) > 0 && in.Method != "" {
		method := strings.ToUpper(in.Method)
		if !slices.Contains(policy.AllowMethods, method) {
			return fmt.Errorf("%w: subject %q cannot use method %s", ErrPolicyDenied, in.Subject.ID, method)
		}
	}

	return nil
}

// Compile pre-compiles all rules in r so Match and MatchWithDetail never
// re-compile regexes or CIDRs per call.
func (r *Router) Compile() {
	if r == nil {
		return
	}
	for i := range r.rules {
		if r.rules[i].compiled == nil {
			r.rules[i].compiled = compileRule(r.rules[i])
		}
	}
}

// Match returns the first matching outbound name, falling back to a Subject's
// requested pool tag (if valid in validOutbounds) or DefaultOutbound.
func (r *Router) Match(in Input, validOutbounds map[string]struct{}) string {
	outbound, _, _ := r.MatchWithDetail(in, validOutbounds)
	return outbound
}

// MatchWithDetail returns the matched outbound name, the 0-based rule index
// (-1 if no rule matched), and the decision source ("rule", "subject_pool", or "default").
func (r *Router) MatchWithDetail(in Input, validOutbounds map[string]struct{}) (outbound string, ruleIdx int, source string) {
	if r == nil {
		return "direct", -1, "default"
	}
	ctx := prepareMatchInput(in)
	ctx.geo = r.geoMatcher()

	for i := range r.rules {
		rule := &r.rules[i]
		cr := rule.compiled
		if cr == nil {
			cr = compileRule(*rule)
		}
		if matchesCompiledRule(cr, &ctx) {
			return rule.Outbound, i, "rule"
		}
	}

	if in.Subject.Pool != "" {
		if _, ok := validOutbounds[in.Subject.Pool]; ok {
			return in.Subject.Pool, -1, "subject_pool"
		}
	}

	return r.defaultOutbound, -1, "default"
}

// Resolve evaluates the Graph DAG starting at g.Entry and returns the ordered
// list of outbound hop names, detecting cycles and enforcing max depth.
func (g *Graph) Resolve(in Input, validOutbounds map[string]struct{}) ([]string, error) {
	if g == nil || g.Entry == "" {
		return nil, errors.New("router: empty graph or entry node")
	}
	if len(g.Nodes) == 0 {
		return nil, errors.New("router: graph has no nodes")
	}
	g.Compile()

	ctx := prepareMatchInput(in)
	ctx.geo = g.geoMatcher()
	var visitedArr [8]string
	visitedList := visitedArr[:0]
	var visitedMap map[string]struct{}
	hops := make([]string, 0, 4)

	cur := g.Entry
	for depth := 0; cur != ""; depth++ {
		if depth >= maxGraphDepth {
			return nil, fmt.Errorf("router: graph max depth (%d) exceeded", maxGraphDepth)
		}
		if visitedMap != nil {
			if _, seen := visitedMap[cur]; seen {
				return nil, fmt.Errorf("router: cycle detected at node %q", cur)
			}
			visitedMap[cur] = struct{}{}
		} else if slices.Contains(visitedList, cur) {
			return nil, fmt.Errorf("router: cycle detected at node %q", cur)
		} else if len(visitedList) < cap(visitedList) {
			visitedList = append(visitedList, cur)
		} else {
			visitedMap = make(map[string]struct{}, len(g.Nodes))
			for _, v := range visitedList {
				visitedMap[v] = struct{}{}
			}
			visitedMap[cur] = struct{}{}
		}

		node, ok := g.Nodes[cur]
		if !ok {
			return nil, fmt.Errorf("router: graph node %q not found", cur)
		}

		matched := false
		var nextNode string
		for i := range node.Rules {
			rule := &node.Rules[i]
			if matchesCompiledRule(compileRule(*rule), &ctx) {
				matched = true
				if rule.Outbound != "" {
					if validOutbounds != nil {
						if _, valid := validOutbounds[rule.Outbound]; !valid {
							return nil, fmt.Errorf("router: unknown outbound %q in node %q", rule.Outbound, cur)
						}
					}
					hops = append(hops, rule.Outbound)
				}
				if rule.Next != "" {
					nextNode = rule.Next
				} else {
					nextNode = node.Next
				}
				break
			}
		}

		if !matched {
			outbound := node.Default
			if outbound == "" && in.Subject.Pool != "" && validOutbounds != nil {
				if _, valid := validOutbounds[in.Subject.Pool]; valid {
					outbound = in.Subject.Pool
				}
			}
			if outbound != "" {
				if validOutbounds != nil {
					if _, valid := validOutbounds[outbound]; !valid {
						return nil, fmt.Errorf("router: unknown default outbound %q in node %q", outbound, cur)
					}
				}
				hops = append(hops, outbound)
			}
			nextNode = node.Next
		}

		cur = nextNode
	}

	return hops, nil
}

type matchInput struct {
	subjectID      string
	subjectTags    map[string]string
	host           string
	port           uint16
	method         string
	protocol       string
	network        string
	destIP         netip.Addr
	resolveDestIP  func() netip.Addr
	destIPResolved bool
	geo            geo.Matcher
	clientIP       netip.Addr
	rawURL         string
	path           string
	headers        http.Header
	query          url.Values
	queryParsed    bool
	procName       string
	procPath       string
}

func prepareMatchInput(in Input) matchInput {
	destIP := in.DestIP
	destIPResolved := false
	if destIP.IsValid() {
		if destIP.Is4In6() {
			destIP = destIP.Unmap()
		}
		destIPResolved = true
	}
	clientIP := in.ClientIP
	if clientIP.IsValid() && clientIP.Is4In6() {
		clientIP = clientIP.Unmap()
	}

	path := in.Path
	if path == "" && in.URL != "" {
		if u, err := url.Parse(in.URL); err == nil {
			path = u.Path
		}
	}

	return matchInput{
		subjectID:      in.Subject.ID,
		subjectTags:    in.Subject.Tags,
		host:           normalizeHost(in.Host),
		port:           in.Port,
		method:         fastToUpperASCII(in.Method),
		protocol:       fastToLowerTrimASCII(in.Protocol),
		network:        fastToLowerTrimASCII(in.Network),
		destIP:         destIP,
		resolveDestIP:  in.ResolveDestIP,
		destIPResolved: destIPResolved,
		clientIP:       clientIP,
		rawURL:         in.URL,
		path:           path,
		headers:        in.Headers,
		procName:       fastToLowerASCII(in.Process.Name),
		procPath:       in.Process.Path,
	}
}

func (m *matchInput) getDestIP() netip.Addr {
	if m.destIPResolved {
		return m.destIP
	}
	m.destIPResolved = true
	if m.resolveDestIP != nil {
		ip := m.resolveDestIP()
		if ip.IsValid() && ip.Is4In6() {
			ip = ip.Unmap()
		}
		m.destIP = ip
	}
	return m.destIP
}

func fastToUpperASCII(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 0x80 {
			return strings.ToUpper(s)
		}
	}
	return s
}

func fastToLowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

func fastToLowerTrimASCII(s string) string {
	s = strings.TrimSpace(s)
	return fastToLowerASCII(s)
}

func (m *matchInput) getQuery() url.Values {
	if !m.queryParsed {
		m.queryParsed = true
		raw := m.rawURL
		if raw == "" && strings.Contains(m.path, "?") {
			raw = m.path
		}
		if raw != "" {
			if u, err := url.Parse(raw); err == nil {
				m.query = u.Query()
			}
		}
	}
	return m.query
}

func matchesCompiledRule(rule *compiledRule, in *matchInput) bool {
	if rule != nil && rule.invalid {
		return false
	}
	if len(rule.subjects) > 0 && !slices.Contains(rule.subjects, in.subjectID) {
		return false
	}
	if len(rule.subjectTags) > 0 {
		for k, v := range rule.subjectTags {
			if in.subjectTags == nil || in.subjectTags[k] != v {
				return false
			}
		}
	}
	if len(rule.protocols) > 0 && !slices.Contains(rule.protocols, in.protocol) {
		return false
	}
	if len(rule.networks) > 0 && !slices.Contains(rule.networks, in.network) {
		return false
	}
	if len(rule.methods) > 0 && !slices.Contains(rule.methods, in.method) {
		return false
	}
	if len(rule.ports) > 0 || len(rule.portRanges) > 0 {
		portMatched := slices.Contains(rule.ports, in.port)
		if !portMatched {
			for _, pr := range rule.portRanges {
				if in.port >= pr.Min && in.port <= pr.Max {
					portMatched = true
					break
				}
			}
		}
		if !portMatched {
			return false
		}
	}
	if len(rule.exactDomains) > 0 && !slices.Contains(rule.exactDomains, in.host) {
		return false
	}
	if len(rule.domainSuffix) > 0 {
		matched := false
		for _, pat := range rule.domainSuffix {
			if matchDomainPattern(in.host, pat) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(rule.domainKeywords) > 0 {
		matched := false
		for _, kw := range rule.domainKeywords {
			if kw != "" && strings.Contains(in.host, kw) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(rule.domainRegex) > 0 {
		if !matchAnyRegex(rule.domainRegex, in.host) {
			return false
		}
	}
	if len(rule.geoSite) > 0 {
		if in.geo == nil || in.host == "" {
			return false
		}
		matched := false
		for _, cat := range rule.geoSite {
			if in.geo.MatchGeoSite(cat, in.host) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(rule.clientCIDRs) > 0 {
		if !matchAnyCIDR(rule.clientCIDRs, in.clientIP) {
			return false
		}
	}
	if len(rule.urlRegex) > 0 {
		if !matchAnyRegex(rule.urlRegex, in.rawURL) {
			return false
		}
	}
	if len(rule.pathPrefixes) > 0 {
		matched := false
		for _, p := range rule.pathPrefixes {
			if strings.HasPrefix(in.path, p) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(rule.headers) > 0 {
		if in.headers == nil {
			return false
		}
		for _, kv := range rule.headers {
			vals := in.headers.Values(kv.key)
			if len(vals) == 0 || !matchAnyKVValue(vals, kv) {
				return false
			}
		}
	}
	if len(rule.queryParams) > 0 {
		q := in.getQuery()
		if len(q) == 0 {
			return false
		}
		for _, kv := range rule.queryParams {
			vals, ok := q[kv.key]
			if !ok || len(vals) == 0 || !matchAnyKVValue(vals, kv) {
				return false
			}
		}
	}
	if len(rule.processNames) > 0 {
		if in.procName == "" {
			return false
		}
		matched := false
		for _, pat := range rule.processNames {
			if matchWildcard(in.procName, pat) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(rule.processPaths) > 0 {
		if in.procPath == "" {
			return false
		}
		lowerPath := strings.ToLower(in.procPath)
		matched := false
		for _, pat := range rule.processPaths {
			if pat.re != nil {
				if pat.re.MatchString(in.procPath) {
					matched = true
					break
				}
			} else if matchWildcard(lowerPath, pat.wildcard) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(rule.destCIDRs) > 0 {
		if !matchAnyCIDR(rule.destCIDRs, in.getDestIP()) {
			return false
		}
	}
	if len(rule.geoIP) > 0 {
		if in.geo == nil {
			return false
		}
		destIP := in.getDestIP()
		if !destIP.IsValid() {
			return false
		}
		matched := false
		for _, code := range rule.geoIP {
			if in.geo.MatchGeoIP(code, destIP) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(rule.allOf) > 0 {
		for _, sub := range rule.allOf {
			if !matchesCompiledRule(sub, in) {
				return false
			}
		}
	}
	if len(rule.anyOf) > 0 {
		matched := false
		for _, sub := range rule.anyOf {
			if matchesCompiledRule(sub, in) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if rule.not != nil {
		if matchesCompiledRule(rule.not, in) {
			return false
		}
	}

	return true
}

func matchAnyRegex(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re != nil && re.MatchString(s) {
			return true
		}
	}
	return false
}

func matchAnyCIDR(prefixes []netip.Prefix, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func matchAnyKVValue(vals []string, kv compiledKV) bool {
	for _, v := range vals {
		if kv.re != nil {
			if kv.re.MatchString(v) {
				return true
			}
		} else if v == kv.exact {
			return true
		}
	}
	return false
}

// matchWildcard performs glob-style '*' matching on s against pattern.
func matchWildcard(s, pattern string) bool {
	if pattern == "*" {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return s == pattern
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(s, parts[i])
		if idx < 0 {
			return false
		}
		s = s[idx+len(parts[i]):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

func compileRegexes(patterns []string) []*regexp.Regexp {
	if len(patterns) == 0 {
		return nil
	}
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		if re, err := regexp.Compile(p); err == nil {
			out = append(out, re)
		}
	}
	return out
}

func compileCIDRs(cidrs []string) []netip.Prefix {
	if len(cidrs) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p)
		} else if addr, err := netip.ParseAddr(c); err == nil {
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

func compileKVMap(m map[string]string) []compiledKV {
	if len(m) == 0 {
		return nil
	}
	out := make([]compiledKV, 0, len(m))
	for k, v := range m {
		kv := compiledKV{key: k}
		if strings.HasPrefix(v, "~") {
			if re, err := regexp.Compile(v[1:]); err == nil {
				kv.re = re
			} else {
				kv.exact = v
			}
		} else {
			kv.exact = v
		}
		out = append(out, kv)
	}
	return out
}

func compilePathPatterns(patterns []string) []compiledPathPat {
	if len(patterns) == 0 {
		return nil
	}
	out := make([]compiledPathPat, 0, len(patterns))
	for _, p := range patterns {
		if strings.HasPrefix(p, "~") {
			if re, err := regexp.Compile(p[1:]); err == nil {
				out = append(out, compiledPathPat{re: re})
				continue
			}
		}
		out = append(out, compiledPathPat{wildcard: strings.ToLower(p)})
	}
	return out
}

func matchDomainPattern(host, pattern string) bool {
	if host == "" || pattern == "" {
		return false
	}
	switch {
	case strings.HasPrefix(pattern, "*."):
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) || host == pattern[2:]
	case strings.HasPrefix(pattern, "."):
		return strings.HasSuffix(host, pattern) || host == pattern[1:]
	default:
		return host == pattern
	}
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func normalizeLower(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = normalizeHost(s)
	}
	return out
}

func normalizeSimpleLower(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(strings.TrimSpace(s))
	}
	return out
}

func normalizePatterns(in []string) []string {
	return normalizeLower(in)
}

func normalizeUpper(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToUpper(strings.TrimSpace(s))
	}
	return out
}

// Validate rejects invalid predicates before any rule can be published.
func (m RuleSpec) Validate() error {
	for _, xs := range [][]string{m.Subjects, m.Protocols, m.Networks, m.ExactDomains, m.DomainSuffix, m.DomainKeywords, m.GeoIP, m.GeoSite, m.Methods, m.PathPrefixes, m.ProcessNames, m.ProcessPaths} {
		for _, x := range xs {
			if strings.TrimSpace(x) == "" {
				return fmt.Errorf("empty predicate")
			}
		}
	}
	for _, xs := range [][]string{m.DomainRegex, m.URLRegex} {
		for _, x := range xs {
			if x == "" {
				return fmt.Errorf("empty regular expression")
			}
			if _, err := regexp.Compile(x); err != nil {
				return err
			}
		}
	}
	for _, xs := range [][]string{m.ClientCIDRs, m.DestCIDRs} {
		for _, x := range xs {
			x = strings.TrimSpace(x)
			if _, err := netip.ParsePrefix(x); err != nil {
				if _, e := netip.ParseAddr(x); e != nil {
					return err
				}
			}
		}
	}
	check := func(x string) error {
		if strings.HasPrefix(x, "~") {
			if len(x) == 1 {
				return fmt.Errorf("empty pattern")
			}
			_, err := regexp.Compile(x[1:])
			return err
		}
		return nil
	}
	for _, pairs := range []map[string]string{m.Headers, m.QueryParams} {
		for k, v := range pairs {
			if k == "" {
				return fmt.Errorf("empty predicate key")
			}
			if err := check(v); err != nil {
				return err
			}
		}
	}
	for _, v := range m.ProcessPaths {
		if err := check(v); err != nil {
			return err
		}
	}
	for _, p := range m.Ports {
		if p == 0 {
			return fmt.Errorf("invalid port")
		}
	}
	for _, p := range m.PortRanges {
		if p.Min == 0 || p.Max < p.Min {
			return fmt.Errorf("invalid port range")
		}
	}
	for _, xs := range [][]RuleSpec{m.AllOf, m.AnyOf} {
		for _, child := range xs {
			if err := child.Validate(); err != nil {
				return err
			}
		}
	}
	if m.Not != nil {
		return m.Not.Validate()
	}
	return nil
}
