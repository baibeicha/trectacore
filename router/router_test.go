package router

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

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
