package router

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/baibeicha/trectacore/geo"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/process"
)

func TestRouterAuthorizeAndMatch(t *testing.T) {
	r := New(
		[]SubjectPolicy{
			{
				ID:           "billing",
				AllowDomains: []string{"api.stripe.com", "*.slack.com"},
				AllowPorts:   []uint16{443},
				AllowMethods: []string{"POST", "GET"},
			},
		},
		[]RuleSpec{
			{
				DomainSuffix: []string{".dev"},
				Outbound:     "dev-pool",
			},
		},
		"direct",
	)

	valid := map[string]struct{}{
		"direct":   {},
		"dev-pool": {},
		"eu-pool":  {},
	}

	if err := r.Authorize(Input{
		Subject: pipeline.Subject{ID: "billing"},
		Host:    "API.STRIPE.COM.",
		Port:    443,
		Method:  "post",
	}); err != nil {
		t.Fatalf("expected billing stripe access to pass, got %v", err)
	}

	if err := r.Authorize(Input{
		Subject: pipeline.Subject{ID: "billing"},
		Host:    "hooks.slack.com",
		Port:    443,
		Method:  "POST",
	}); err != nil {
		t.Fatalf("expected wildcard subdomain to pass, got %v", err)
	}

	if err := r.Authorize(Input{
		Subject: pipeline.Subject{ID: "billing"},
		Host:    "evil.example.com",
		Port:    443,
		Method:  "GET",
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("expected unapproved domain to be denied, got %v", err)
	}

	if err := r.Authorize(Input{
		Subject: pipeline.Subject{ID: "billing"},
		Host:    "api.stripe.com",
		Port:    80,
		Method:  "GET",
	}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("expected unapproved port 80 to be denied, got %v", err)
	}

	if got := r.Match(Input{Host: "app.dev", Port: 443}, valid); got != "dev-pool" {
		t.Fatalf("expected rule match dev-pool, got %q", got)
	}

	if got := r.Match(Input{
		Subject: pipeline.Subject{ID: "work", Pool: "eu-pool"},
		Host:    "example.com",
		Port:    443,
	}, valid); got != "eu-pool" {
		t.Fatalf("expected subject pool tag fallback eu-pool, got %q", got)
	}

	if got := r.Match(Input{Host: "example.com", Port: 443}, valid); got != "direct" {
		t.Fatalf("expected default direct, got %q", got)
	}
}

func TestRouterExtendedPredicates(t *testing.T) {
	valid := map[string]struct{}{
		"direct":   {},
		"corp":     {},
		"mitm-gw":  {},
		"blocked":  {},
		"browser":  {},
		"internal": {},
	}

	r := New(nil, []RuleSpec{
		{
			SubjectTags: map[string]string{"env": "prod", "tier": "1"},
			Protocols:   []string{"https"},
			Networks:    []string{"tcp"},
			PortRanges:  []PortRange{{Min: 8000, Max: 9000}},
			Outbound:    "corp",
		},
		{
			DomainKeywords: []string{"internal"},
			DestCIDRs:      []string{"10.0.0.0/8"},
			ClientCIDRs:    []string{"192.168.1.0/24"},
			Outbound:       "internal",
		},
		{
			DomainRegex:  []string{`^api-v[0-9]+\.example\.com$`},
			URLRegex:     []string{`/v[0-9]+/users`},
			PathPrefixes: []string{"/v2/"},
			Headers:      map[string]string{"X-Env": "staging", "Authorization": `~^Bearer\s+[a-z0-9]+$`},
			QueryParams:  map[string]string{"mode": "debug", "id": `~^[0-9]+$`},
			Outbound:     "mitm-gw",
		},
		{
			AllOf: []RuleSpec{
				{ProcessNames: []string{"*Chrome*"}},
				{
					AnyOf: []RuleSpec{
						{ProcessPaths: []string{`C:\Program Files\*`}},
						{ProcessPaths: []string{`~^/usr/bin/google-chrome`}},
					},
				},
			},
			Not:      &RuleSpec{ExactDomains: []string{"localhost"}},
			Outbound: "browser",
		},
	}, "direct")

	// 1. SubjectTags + Protocols + Networks + PortRanges
	if got := r.Match(Input{
		Subject:  pipeline.Subject{ID: "svc", Tags: map[string]string{"env": "prod", "tier": "1"}},
		Protocol: "HTTPS",
		Network:  "TCP",
		Port:     8443,
	}, valid); got != "corp" {
		t.Fatalf("expected corp, got %q", got)
	}

	// 2. DomainKeywords + DestCIDRs + ClientCIDRs
	if got := r.Match(Input{
		Host:     "git.internal.corp",
		DestIP:   netip.MustParseAddr("10.20.30.40"),
		ClientIP: netip.MustParseAddr("192.168.1.55"),
	}, valid); got != "internal" {
		t.Fatalf("expected internal, got %q", got)
	}

	// 3. DomainRegex + URLRegex + PathPrefixes + Headers + QueryParams
	hdr := make(http.Header)
	hdr.Set("x-env", "staging")
	hdr.Set("Authorization", "Bearer abc123")
	if got := r.Match(Input{
		Host:    "api-v2.example.com",
		URL:     "https://api-v2.example.com/v2/users?mode=debug&id=42",
		Path:    "/v2/users",
		Headers: hdr,
	}, valid); got != "mitm-gw" {
		t.Fatalf("expected mitm-gw, got %q", got)
	}

	// 4. AllOf + AnyOf + Not + ProcessNames + ProcessPaths (wildcard)
	if got := r.Match(Input{
		Host: "example.com",
		Process: process.Info{
			PID:  1234,
			Name: "chrome.exe",
			Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`,
		},
	}, valid); got != "browser" {
		t.Fatalf("expected browser, got %q", got)
	}

	// ProcessPaths regex + Not guard
	if got := r.Match(Input{
		Host: "localhost",
		Process: process.Info{
			PID:  1235,
			Name: "chrome",
			Path: "/usr/bin/google-chrome",
		},
	}, valid); got != "direct" {
		t.Fatalf("expected Not rule to exclude localhost and fall back to direct, got %q", got)
	}
}

func TestGraphResolveMultiHopAndCycle(t *testing.T) {
	valid := map[string]struct{}{
		"edge-gw":    {},
		"egress-eu":  {},
		"egress-us":  {},
		"direct":     {},
		"audit-sink": {},
	}

	g := &Graph{
		Entry: "classify",
		Nodes: map[string]GraphNode{
			"classify": {
				Name: "classify",
				Rules: []RuleSpec{
					{
						Protocols: []string{"https"},
						Outbound:  "edge-gw",
						Next:      "region",
					},
				},
				Default: "direct",
			},
			"region": {
				Name: "region",
				Rules: []RuleSpec{
					{
						DomainSuffix: []string{".eu"},
						Outbound:     "egress-eu",
						Next:         "audit",
					},
				},
				Default: "egress-us",
				Next:    "audit",
			},
			"audit": {
				Name:    "audit",
				Default: "audit-sink",
			},
		},
	}

	hops, err := g.Resolve(Input{
		Protocol: "https",
		Host:     "service.eu",
	}, valid)
	if err != nil {
		t.Fatalf("unexpected Resolve error: %v", err)
	}
	want := []string{"edge-gw", "egress-eu", "audit-sink"}
	if !slices.Equal(hops, want) {
		t.Fatalf("expected hops %v, got %v", want, hops)
	}

	// Default branch in region -> egress-us -> audit-sink
	hops2, err := g.Resolve(Input{
		Protocol: "https",
		Host:     "service.com",
	}, valid)
	if err != nil {
		t.Fatalf("unexpected Resolve error: %v", err)
	}
	want2 := []string{"edge-gw", "egress-us", "audit-sink"}
	if !slices.Equal(hops2, want2) {
		t.Fatalf("expected hops %v, got %v", want2, hops2)
	}

	// Cycle detection
	cyclic := &Graph{
		Entry: "a",
		Nodes: map[string]GraphNode{
			"a": {Name: "a", Default: "direct", Next: "b"},
			"b": {Name: "b", Default: "direct", Next: "a"},
		},
	}
	if _, err := cyclic.Resolve(Input{}, valid); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got %v", err)
	}

	// Missing node detection
	broken := &Graph{
		Entry: "a",
		Nodes: map[string]GraphNode{
			"a": {Name: "a", Default: "direct", Next: "missing"},
		},
	}
	if _, err := broken.Resolve(Input{}, valid); err == nil {
		t.Fatal("expected error for missing node")
	}
}

func BenchmarkRouterMatch(b *testing.B) {
	rules := []RuleSpec{
		{DomainSuffix: []string{".corp.internal"}, Ports: []uint16{443, 8443}, Outbound: "corp"},
		{DomainKeywords: []string{"metrics"}, Protocols: []string{"http", "https"}, Outbound: "obs"},
		{ExactDomains: []string{"api.ipify.org"}, Methods: []string{"GET", "CONNECT"}, Outbound: "edge"},
	}
	r := New(nil, rules, "direct")
	valid := map[string]struct{}{"direct": {}, "corp": {}, "obs": {}, "edge": {}}
	in := Input{
		Protocol: "connect",
		Network:  "tcp",
		Method:   "CONNECT",
		Host:     "api.ipify.org",
		Port:     443,
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if got := r.Match(in, valid); got != "edge" {
			b.Fatalf("Match = %q, want edge", got)
		}
	}
}

func BenchmarkGraphResolve(b *testing.B) {
	valid := map[string]struct{}{"edge": {}, "egress": {}, "direct": {}}
	g := &Graph{
		Entry: "start",
		Nodes: map[string]GraphNode{
			"start": {
				Name:    "start",
				Rules:   []RuleSpec{{Protocols: []string{"https"}, Outbound: "edge", Next: "end"}},
				Default: "direct",
			},
			"end": {
				Name:    "end",
				Rules:   []RuleSpec{{DomainSuffix: []string{".org"}, Outbound: "egress"}},
				Default: "direct",
			},
		},
	}
	g.Compile()
	in := Input{Protocol: "https", Host: "api.ipify.org"}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if hops, err := g.Resolve(in, valid); err != nil || len(hops) != 2 {
			b.Fatalf("Resolve = %v, %v", hops, err)
		}
	}
}


func TestMatchWithDetail(t *testing.T) {
	r := New(nil, []RuleSpec{
		{ExactDomains: []string{"api.example.com"}, Outbound: "proxy-us"},
		{DomainSuffix: []string{".cn"}, Outbound: "direct"},
	}, "fallback")
	valid := map[string]struct{}{
		"proxy-us": {},
		"direct":   {},
		"fallback": {},
		"vip-pool": {},
	}

	out, idx, src := r.MatchWithDetail(Input{Host: "api.example.com"}, valid)
	if out != "proxy-us" || idx != 0 || src != "rule" {
		t.Fatalf("rule 0 match: got (%q, %d, %q)", out, idx, src)
	}

	out, idx, src = r.MatchWithDetail(Input{Host: "news.cn"}, valid)
	if out != "direct" || idx != 1 || src != "rule" {
		t.Fatalf("rule 1 match: got (%q, %d, %q)", out, idx, src)
	}

	out, idx, src = r.MatchWithDetail(Input{
		Host:    "other.org",
		Subject: pipeline.Subject{Pool: "vip-pool"},
	}, valid)
	if out != "vip-pool" || idx != -1 || src != "subject_pool" {
		t.Fatalf("subject_pool match: got (%q, %d, %q)", out, idx, src)
	}

	out, idx, src = r.MatchWithDetail(Input{Host: "other.org"}, valid)
	if out != "fallback" || idx != -1 || src != "default" {
		t.Fatalf("default match: got (%q, %d, %q)", out, idx, src)
	}

	var nilRouter *Router
	out, idx, src = nilRouter.MatchWithDetail(Input{Host: "other.org"}, valid)
	if out != "direct" || idx != -1 || src != "default" {
		t.Fatalf("nil router match: got (%q, %d, %q)", out, idx, src)
	}
}

type stubGeoMatcher struct {
	ips   map[netip.Addr]string
	sites map[string][]string
}

func (s *stubGeoMatcher) MatchGeoIP(code string, ip netip.Addr) bool {
	if s == nil || !ip.IsValid() {
		return false
	}
	return strings.EqualFold(s.ips[ip.Unmap()], code)
}

func (s *stubGeoMatcher) MatchGeoSite(category string, host string) bool {
	if s == nil {
		return false
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, pat := range s.sites[cat] {
		if h == pat || strings.HasSuffix(h, "."+pat) {
			return true
		}
	}
	return false
}

func TestRouterGeoSiteGeoIPLazyResolveAndCombinators(t *testing.T) {
	builtinGeo, err := geo.Load(geo.Options{})
	if err != nil {
		t.Fatalf("geo.Load: %v", err)
	}
	_ = builtinGeo

	gm := &stubGeoMatcher{
		ips: map[netip.Addr]string{
			netip.MustParseAddr("178.124.128.1"): "by",
			netip.MustParseAddr("5.255.255.70"):  "ru",
			netip.MustParseAddr("8.8.8.8"):       "us",
		},
		sites: map[string][]string{
			"youtube":   {"youtube.com", "youtu.be"},
			"ads":       {"doubleclick.net"},
			"google@cn": {"google.cn"},
		},
	}

	valid := map[string]struct{}{
		"direct": {},
		"proxy":  {},
		"block":  {},
		"by-gw":  {},
	}

	r := NewWithGeo(nil, []RuleSpec{
		// Rule 0: GeoSite ads -> block (must not trigger ResolveDestIP)
		{GeoSite: []string{"ads"}, Outbound: "block"},
		// Rule 1: GeoSite youtube -> proxy (must not trigger ResolveDestIP)
		{GeoSite: []string{"youtube"}, Outbound: "proxy"},
		// Rule 2: AllOf + Not combining GeoSite + GeoIP
		{
			AllOf: []RuleSpec{
				{GeoIP: []string{"ru", "by"}},
				{Not: &RuleSpec{GeoSite: []string{"google@cn"}}},
			},
			Outbound: "by-gw",
		},
		// Rule 3: AnyOf with GeoIP "us" OR DestCIDRs -> proxy
		{
			AnyOf: []RuleSpec{
				{GeoIP: []string{"us"}},
				{DestCIDRs: []string{"1.1.1.0/24"}},
			},
			Outbound: "proxy",
		},
	}, "direct", gm)

	if !r.NeedsDestIP() {
		t.Fatal("expected NeedsDestIP() = true when GeoIP/DestCIDRs rules are present")
	}
	noIPRouter := NewWithGeo(nil, []RuleSpec{{GeoSite: []string{"youtube"}, Outbound: "proxy"}}, "direct", gm)
	if noIPRouter.NeedsDestIP() {
		t.Fatal("expected NeedsDestIP() = false for domain/geosite-only router")
	}

	// 1. GeoSite rule matches early -> ResolveDestIP must NOT be called.
	var resolveCalls atomic.Int32
	out, idx, _ := r.MatchWithDetail(Input{
		Host: "www.youtube.com",
		ResolveDestIP: func() netip.Addr {
			resolveCalls.Add(1)
			return netip.MustParseAddr("8.8.8.8")
		},
	}, valid)
	if out != "proxy" || idx != 1 {
		t.Fatalf("expected (proxy, 1), got (%q, %d)", out, idx)
	}
	if resolveCalls.Load() != 0 {
		t.Fatalf("expected ResolveDestIP not to be called when earlier GeoSite rule matched, got %d calls", resolveCalls.Load())
	}

	// 2. Domain does not match earlier GeoSite rules -> reaches GeoIP rules;
	// ResolveDestIP must be called AT MOST ONCE even when multiple GeoIP rules evaluate!
	resolveCalls.Store(0)
	out, idx, _ = r.MatchWithDetail(Input{
		Host: "dns.google",
		ResolveDestIP: func() netip.Addr {
			resolveCalls.Add(1)
			return netip.MustParseAddr("8.8.8.8")
		},
	}, valid)
	if out != "proxy" || idx != 3 {
		t.Fatalf("expected (proxy, 3) via GeoIP=us, got (%q, %d)", out, idx)
	}
	if resolveCalls.Load() != 1 {
		t.Fatalf("expected ResolveDestIP to be called exactly once, got %d calls", resolveCalls.Load())
	}

	// 3. Direct DestIP matches Rule 2 (AllOf GeoIP + Not GeoSite@cn).
	out, idx, _ = r.MatchWithDetail(Input{
		Host:   "tut.by",
		DestIP: netip.MustParseAddr("178.124.128.1"),
	}, valid)
	if out != "by-gw" || idx != 2 {
		t.Fatalf("expected (by-gw, 2), got (%q, %d)", out, idx)
	}

	// 4. Not guard excludes google.cn from Rule 2 -> falls back to direct.
	out, idx, _ = r.MatchWithDetail(Input{
		Host:   "maps.google.cn",
		DestIP: netip.MustParseAddr("5.255.255.70"),
	}, valid)
	if out != "direct" || idx != -1 {
		t.Fatalf("expected (direct, -1) due to Not google@cn, got (%q, %d)", out, idx)
	}

	// 5. SetGeoMatcher works dynamically and in Graph DAGs too.
	g := &Graph{
		Entry: "geo-check",
		Nodes: map[string]GraphNode{
			"geo-check": {
				Name: "geo-check",
				Rules: []RuleSpec{
					{GeoSite: []string{"youtube"}, Outbound: "proxy"},
					{GeoIP: []string{"by"}, Outbound: "by-gw"},
				},
				Default: "direct",
			},
		},
	}
	if !g.NeedsDestIP() {
		t.Fatal("expected Graph.NeedsDestIP() = true")
	}
	g.SetGeoMatcher(gm)
	var gCalls atomic.Int32
	hops, err := g.Resolve(Input{
		Host: "portal.by",
		ResolveDestIP: func() netip.Addr {
			gCalls.Add(1)
			return netip.MustParseAddr("178.124.128.1")
		},
	}, valid)
	if err != nil {
		t.Fatalf("Graph.Resolve: %v", err)
	}
	if !slices.Equal(hops, []string{"by-gw"}) || gCalls.Load() != 1 {
		t.Fatalf("expected [by-gw] with 1 resolve call, got %v (%d calls)", hops, gCalls.Load())
	}
}
