package trectacore_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/router"
	"github.com/baibeicha/trectacore/transport"
)

func TestCoreRegistriesExcludeDPITransports(t *testing.T) {
	reg := trectacore.CoreRegistry()
	for _, typ := range []string{"direct", "block", "http", "https", "socks5"} {
		if _, err := reg.Build(transport.Spec{Type: typ}); err != nil && strings.Contains(err.Error(), "unsupported outbound type") {
			t.Fatalf("expected core transport %q to be registered, got %v", typ, err)
		}
	}
	for _, typ := range []string{"trojan", "vless", "ssh", "shadowsocks", "ss"} {
		if _, err := reg.Build(transport.Spec{Type: typ}); err == nil || !strings.Contains(err.Error(), "unsupported outbound type") {
			t.Fatalf("expected DPI transport %q NOT to be in CoreRegistry, got err=%v", typ, err)
		}
	}

	inReg := trectacore.CoreInboundRegistry()
	for _, typ := range []string{"mixed", "http", "https-proxy", "https"} {
		if !inReg.Has(typ) {
			t.Fatalf("expected core inbound %q to be registered", typ)
		}
	}
	if inReg.Has("trojan") {
		t.Fatal("expected trojan inbound NOT to be in CoreInboundRegistry")
	}
}

func TestWithProcessLookupPopulatesProcessInfo(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.DenyPrivateNetworks = false
	cfg.DefaultOutbound = "direct"

	var called atomic.Bool
	eng, err := trectacore.New(cfg, trectacore.WithProcessLookup(func(remote, local netip.AddrPort, network string) (router.ProcessInfo, bool) {
		called.Store(true)
		return router.ProcessInfo{
			PID:  4242,
			Name: "curl.exe",
			Path: `C:\Windows\System32\curl.exe`,
		}, true
	}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	req := httptest.NewRequest(http.MethodGet, upstream.URL, nil)
	req.RemoteAddr = "127.0.0.1:54321"
	localAddr, _ := netip.ParseAddrPort("127.0.0.1:8080")
	ctx := context.WithValue(req.Context(), http.LocalAddrContextKey, net.TCPAddrFromAddrPort(localAddr))
	req = req.WithContext(ctx)

	resp, err := eng.RoundTripper().RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_ = resp.Body.Close()

	if !called.Load() {
		t.Fatal("expected ProcessLookupFunc to be called")
	}
	events := eng.RecentEvents(10)
	if len(events) == 0 {
		t.Fatal("expected at least one TrafficEvent")
	}
	last := events[len(events)-1]
	if last.Request.ProcessPID != 4242 || last.Request.ProcessName != "curl.exe" {
		t.Fatalf("unexpected process metadata in event: %+v", last.Request)
	}
}

type stubPolicyEnforcer struct {
	blockErr error
	egressIP netip.Addr
	checks   atomic.Int32
}

func (s *stubPolicyEnforcer) CheckTarget(ctx context.Context, subj pipeline.Subject, network, host string, port uint16) error {
	s.checks.Add(1)
	return s.blockErr
}

func (s *stubPolicyEnforcer) ResolveEgressIP(ctx context.Context, subj pipeline.Subject) (netip.Addr, bool) {
	if s.egressIP.IsValid() {
		return s.egressIP, true
	}
	return netip.Addr{}, false
}

func TestTargetPolicyEnforcerCheckTargetAndResolveEgressIP(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	blockErr := errors.New("tenant target blocked")
	enforcer := &stubPolicyEnforcer{blockErr: blockErr}

	cfg := trectacore.DefaultConfig()
	cfg.SSRF.DenyPrivateNetworks = false
	cfg.DefaultOutbound = "direct"

	eng, err := trectacore.New(cfg, trectacore.WithPolicyEnforcer(enforcer))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	subj := pipeline.Subject{ID: "tenant-a"}

	// 1. DialTarget (SOCKS4/SOCKS5 TCP path)
	if _, err := eng.DialTarget(context.Background(), subj, "tcp", "example.com:80"); !errors.Is(err, blockErr) {
		t.Fatalf("expected DialTarget to fail with %v, got %v", blockErr, err)
	}

	// 2. DialTargetPacket (UDP path)
	if _, err := eng.DialTargetPacket(context.Background(), subj, "example.com:53"); !errors.Is(err, blockErr) {
		t.Fatalf("expected DialTargetPacket to fail with %v, got %v", blockErr, err)
	}

	// 3. handleConnect (HTTP CONNECT path)
	rec := httptest.NewRecorder()
	connectReq := httptest.NewRequest(http.MethodConnect, "http://example.com:443", nil)
	connectReq.Host = "example.com:443"
	eng.ServeHTTP(rec, connectReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP CONNECT to return 403, got %d", rec.Code)
	}

	// 4. HTTP forward inbound path
	recHTTP := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodGet, upstream.URL, nil)
	eng.ServeHTTP(recHTTP, httpReq)
	if recHTTP.Code != http.StatusBadGateway && recHTTP.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP forward to be blocked (403/502), got %d", recHTTP.Code)
	}

	if enforcer.checks.Load() < 4 {
		t.Fatalf("expected at least 4 CheckTarget invocations, got %d", enforcer.checks.Load())
	}

	// 5. ResolveEgressIP applied when dialing direct
	enforcer.blockErr = nil
	enforcer.egressIP = netip.MustParseAddr("127.0.0.1")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	conn, err := eng.DialTarget(context.Background(), subj, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DialTarget with ResolveEgressIP: %v", err)
	}
	localIP, _, _ := net.SplitHostPort(conn.LocalAddr().String())
	_ = conn.Close()
	if localIP != "127.0.0.1" {
		t.Fatalf("expected local egress IP 127.0.0.1, got %s", localIP)
	}
}

func TestTopLevelEgressPropagatedToInboundSpec(t *testing.T) {
	var captured inbound.Spec
	built := make(chan struct{})
	inReg := trectacore.CoreInboundRegistry()
	inReg.Register("test-egress", func(spec inbound.Spec) (inbound.ListenerServer, error) {
		captured = spec
		close(built)
		return inbound.NewMixedFromSpec(inbound.Spec{
			Type:    "mixed",
			Listen:  spec.Listen,
			Backend: spec.Backend,
			Guard:   spec.Guard,
		})
	})

	cfg := trectacore.DefaultConfig()
	cfg.Egress = &trectacore.EgressConfig{
		AuditEnabled: true,
		Services: []trectacore.EgressServiceConfig{
			{Name: "api", TargetBaseURL: "https://upstream.internal"},
		},
	}

	eng, err := trectacore.New(cfg, trectacore.WithInboundRegistry(inReg))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	go func() {
		errCh <- eng.ServeListener(trectacore.ListenerConfig{Type: "test-egress", Listen: ln.Addr().String()}, ln)
	}()

	<-built
	_ = eng.Shutdown(context.Background())
	<-errCh

	if captured.Egress == nil || !captured.Egress.AuditEnabled || len(captured.Egress.Services) != 1 {
		t.Fatalf("expected top-level Egress to propagate into inbound.Spec.Egress, got %+v", captured.Egress)
	}
}
