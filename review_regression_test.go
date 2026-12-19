package trectacore_test

import (
	"context"
	"errors"
	core "github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/pool"
	"github.com/baibeicha/trectacore/router"
	"github.com/baibeicha/trectacore/transport"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"time"
)

type reviewDialer struct {
	peer   net.Conn
	closed bool
}

func (d *reviewDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	a, b := net.Pipe()
	d.peer = b
	return a, nil
}
func (d *reviewDialer) Close() error {
	d.closed = true
	if d.peer != nil {
		d.peer.Close()
	}
	return nil
}

type reviewUDP struct{ *reviewDialer }

func (u reviewUDP) DialPacket(context.Context, string) (net.PacketConn, error) {
	panic("unexpected call")
}
func reviewCheck(e error) {
	if e != nil {
		panic(e)
	}
}

type reviewClosedListener struct{}

func (reviewClosedListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (reviewClosedListener) Close() error              { return nil }
func (reviewClosedListener) Addr() net.Addr            { return &net.TCPAddr{} }

func TestReviewPoolCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p, err := pool.New([]pool.MemberSpec{{Name: "t", Dialer: &reviewDialer{}}, {Name: "u", Dialer: reviewUDP{&reviewDialer{}}}}, pool.Options{Strategy: pool.StrategyFallback})
	reviewCheck(err)
	if pc, _, err := p.DialPacketWithKey(ctx, "x:123", "k"); pc != nil || !errors.Is(err, context.Canceled) {
		t.Fatal(pc, err)
	}
	cfg := core.DefaultConfig()
	cfg.Outbounds = []core.OutboundConfig{{Name: "x", Type: "direct"}, {Name: "p", Type: "pool", Pool: &core.PoolConfig{Strategy: "url-test", Members: []string{"x"}}}}
	e, err := core.New(cfg)
	reviewCheck(err)
	defer e.Shutdown(context.Background())
	if _, err = e.BenchmarkGroup(ctx, "p", "http://demo.invalid/", ""); !errors.Is(err, context.Canceled) || !e.GroupStatuses()["p"].Members[0].Healthy {
		t.Fatal(err)
	}
}
func TestReviewGeneration(t *testing.T) {
	ctx := context.Background()
	reg := core.CoreRegistry()
	var created []*reviewDialer
	reg.Register("mock", func(transport.Spec) (transport.Dialer, error) {
		d := &reviewDialer{}
		created = append(created, d)
		return d, nil
	})
	cfg := core.DefaultConfig()
	cfg.Outbounds = []core.OutboundConfig{{Name: "x", Type: "mock"}, {Name: "missing", Type: "unknown"}}
	if _, err := core.New(cfg, core.WithTransportRegistry(reg)); err == nil || !created[0].closed {
		t.Fatal("failed build leaked")
	}
	cfg.Outbounds = cfg.Outbounds[:1]
	cfg.DefaultOutbound = "x"
	cfg.RingBufferSize = 1
	e, err := core.New(cfg, core.WithTransportRegistry(reg))
	reviewCheck(err)
	defer e.Shutdown(ctx)
	c, err := e.Dialer().DialContext(ctx, "tcp", "demo.invalid:1234")
	reviewCheck(err)
	if e.Snapshot().Outbounds["x"].Active != 1 {
		t.Fatal(e.Snapshot())
	}
	next := *cfg
	next.RingBufferSize = 4
	reviewCheck(e.Reload(&next))
	if created[1].closed {
		t.Fatal("premature close")
	}
	go created[1].peer.Write([]byte("x"))
	c.SetReadDeadline(time.Now().Add(time.Second))
	_, err = c.Read(make([]byte, 1))
	reviewCheck(err)
	reviewCheck(c.Close())
	if !created[1].closed || e.Snapshot().BytesIn != 1 || e.Snapshot().ActiveConns != 0 {
		t.Fatal(e.Snapshot())
	}
	c, err = e.DialTarget(ctx, pipeline.Subject{}, "tcp", "demo.invalid:1234")
	reviewCheck(err)
	c.Close()
	if len(e.RecentEvents(0)) != 2 {
		t.Fatal("history capacity")
	}
	cfg.Routes = []core.RouteConfig{{Outbound: "block", Match: core.MatchRule{Not: &core.MatchRule{DomainRegex: []string{"["}}}}}
	if e.Reload(cfg) == nil || e.Snapshot().ReloadCount != 1 {
		t.Fatal("bad regex published")
	}
	cfg.Routes[0].Match = core.MatchRule{}
	reviewCheck(e.Reload(cfg))
	exp := e.ExplainRoute(router.Input{Host: "demo.invalid"})
	if !exp.Allowed || exp.Outcome != "blocked" || exp.MatchedRuleIndex != 0 {
		t.Fatal(exp)
	}
}
func TestReviewListenerAndShutdown(t *testing.T) {
	ctx := context.Background()
	reg := core.CoreRegistry()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error)
	d := &reviewDialer{}
	reg.Register("slow", func(transport.Spec) (transport.Dialer, error) { close(entered); <-release; return d, nil })
	e, err := core.New(core.DefaultConfig(), core.WithTransportRegistry(reg))
	reviewCheck(err)
	m, err := inbound.NewMixedFromSpec(core.InboundSpec(core.ListenerConfig{Type: "mixed"}, e, nil))
	reviewCheck(err)
	reviewCheck(m.Serve(reviewClosedListener{}))
	remove := e.TunnelRegistry().Register("demo", "demo.invalid", func(string) { t.Error("shared registry closed") })
	if e.TunnelRegistry().ActiveCount() != 1 {
		t.Fatal("registry unavailable")
	}
	remove()
	cfg := core.DefaultConfig()
	cfg.Outbounds = []core.OutboundConfig{{Name: "slow", Type: "slow"}}
	go func() { done <- e.Reload(cfg) }()
	<-entered
	reviewCheck(e.Shutdown(ctx))
	close(release)
	if err := <-done; !errors.Is(err, core.ErrEngineClosed) || !d.closed {
		t.Fatal(err)
	}
}
func TestReviewHTTPBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Length", "9")
		io.WriteString(w, "abc")
	}))
	defer srv.Close()
	cfg := core.DefaultConfig()
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	e, err := core.New(cfg)
	reviewCheck(err)
	defer e.Shutdown(context.Background())
	resp, err := (&http.Client{Transport: e.RoundTripper()}).Post(srv.URL, "text/plain", strings.NewReader("xy"))
	reviewCheck(err)
	if e.Snapshot().ActiveConns != 1 {
		t.Fatal(e.Snapshot())
	}
	_, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body.Close()
	snap := e.Snapshot()
	ev := e.RecentEvents(1)[0]
	if err == nil || snap.ActiveConns != 0 || snap.BytesIn != 3 || snap.BytesOut != 2 || ev.Error == "" || ev.State != pipeline.EventStateClosed {
		t.Fatal(err, snap, ev)
	}
}

type reviewRedirect string

func (d reviewRedirect) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, string(d))
}
func TestReviewPoolHTTP(t *testing.T) {
	reg := core.CoreRegistry()
	reg.Register("redirect", func(spec transport.Spec) (transport.Dialer, error) { return reviewRedirect(spec.Addr), nil })
	cfg := core.DefaultConfig()
	for _, name := range []string{"a", "b"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, name) }))
		defer srv.Close()
		cfg.Outbounds = append(cfg.Outbounds, core.OutboundConfig{Name: name, Type: "redirect", Addr: srv.Listener.Addr().String()})
	}
	cfg.Outbounds = append(cfg.Outbounds, core.OutboundConfig{Name: "p", Type: "pool", Pool: &core.PoolConfig{Strategy: "select", Selected: "a", Members: []string{"a", "b"}, URL: "http://demo.invalid/group", Timeout: time.Second}})
	cfg.DefaultOutbound = "p"
	cfg.LatencyTest.Timeout = time.Nanosecond
	e, err := core.New(cfg, core.WithTransportRegistry(reg))
	reviewCheck(err)
	defer e.Shutdown(context.Background())
	client := http.Client{Transport: e.RoundTripper()}
	for _, name := range []string{"a", "b"} {
		reviewCheck(e.SetGroupSelected("p", name))
		resp, err := client.Get("http://demo.invalid/")
		reviewCheck(err)
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		reviewCheck(err)
		if string(data) != name {
			t.Fatal(string(data))
		}
	}
	for _, url := range []string{"", "http://demo.invalid/custom"} {
		r, err := e.BenchmarkGroup(context.Background(), "p", url, "")
		reviewCheck(err)
		if url == "" {
			url = "http://demo.invalid/group"
		}
		for _, p := range r.Results {
			if !p.OK || p.TargetURL != url {
				t.Fatal(p)
			}
		}
	}
}
func TestReviewProcess(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Routes = []core.RouteConfig{{Match: core.MatchRule{ProcessNames: []string{"example.exe"}}, Outbound: "block"}}
	e, err := core.New(cfg, core.WithProcessLookup(func(netip.AddrPort, netip.AddrPort, string) (router.ProcessInfo, bool) {
		return router.ProcessInfo{Name: "example.exe", PID: 12}, true
	}))
	reviewCheck(err)
	defer e.Shutdown(context.Background())
	sock := pipeline.WithClientAddr(context.Background(), "127.0.0.1:1234")
	sock = context.WithValue(sock, http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080})
	tun := pipeline.WithProcess(context.Background(), pipeline.Process{Name: "example.exe", PID: 12})
	for _, ctx := range []context.Context{sock, tun} {
		_, err = e.DialTarget(ctx, pipeline.Subject{}, "tcp", "demo.invalid:80")
		if !errors.Is(err, core.ErrOutboundBlocked) {
			t.Fatal(err)
		}
		_, err = e.DialTargetPacket(ctx, pipeline.Subject{}, "demo.invalid:80")
		if !errors.Is(err, core.ErrOutboundBlocked) {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://demo.invalid", nil)
		_, err = e.RoundTripper().RoundTrip(req)
		if !errors.Is(err, core.ErrOutboundBlocked) {
			t.Fatal(err)
		}
	}
	for _, ev := range e.RecentEvents(0) {
		if ev.Request.ProcessPID != 12 {
			t.Fatal(ev)
		}
	}
}

type reviewUDPAddr string

func (a reviewUDPAddr) Network() string { return "udp" }
func (a reviewUDPAddr) String() string  { return string(a) }

type reviewDNS struct{}

func (reviewDNS) LookupIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}
func TestReviewUDPDomain(t *testing.T) {
	peer, err := net.ListenPacket("udp", "127.0.0.1:0")
	reviewCheck(err)
	defer peer.Close()
	_, port, _ := net.SplitHostPort(peer.LocalAddr().String())
	d, err := transport.NewDirectDialer(transport.Spec{Resolver: reviewDNS{}})
	reviewCheck(err)
	p, err := pool.New([]pool.MemberSpec{{Name: "direct", Dialer: d}}, pool.Options{})
	reviewCheck(err)
	for _, dialer := range []transport.PacketDialer{d, p} {
		for _, addr := range []net.Addr{reviewUDPAddr("demo.invalid:" + port), peer.LocalAddr()} {
			c, err := dialer.DialPacket(context.Background(), addr.String())
			reviewCheck(err)
			deadline := time.Now().Add(time.Second)
			peer.SetDeadline(deadline)
			c.SetDeadline(deadline)
			_, err = c.WriteTo([]byte("x"), addr)
			reviewCheck(err)
			buf := make([]byte, 1)
			_, source, err := peer.ReadFrom(buf)
			reviewCheck(err)
			_, err = peer.WriteTo(buf, source)
			reviewCheck(err)
			_, _, err = c.ReadFrom(buf)
			reviewCheck(err)
			c.Close()
		}
	}
}

func TestReviewExplainMatrix(t *testing.T) {
	cfg := core.DefaultConfig()
	cfg.Outbounds = append(cfg.Outbounds, core.OutboundConfig{Name: "broken", Type: "graph", Graph: &core.GraphConfig{Entry: "start", Nodes: map[string]core.GraphNodeConfig{"start": {Next: "start", Default: "direct"}}}})
	cfg.Routes = []core.RouteConfig{{Outbound: "broken", Match: core.MatchRule{ExactDomains: []string{"cycle.invalid"}}}, {Outbound: "block", Match: core.MatchRule{ExactDomains: []string{"deny.invalid"}}}}
	cfg.RouteGroups = []core.RouteGroupConfig{{Enabled: true, Name: "test", Outbound: "block", Routes: []core.RouteConfig{{Match: core.MatchRule{ExactDomains: []string{"group.invalid"}}}}}}
	e, err := core.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Shutdown(context.Background())
	for _, tc := range []struct{ host, target, outcome, group string }{{"cycle.invalid", "broken", "error", ""}, {"deny.invalid", "block", "blocked", ""}, {"group.invalid", "block", "blocked", "test"}, {"default.invalid", "direct", "routed", ""}} {
		exp := e.ExplainRoute(router.Input{Host: tc.host, Port: 80})
		if !exp.Allowed || exp.Outcome != tc.outcome || exp.TargetOutbound != tc.target || exp.MatchedRuleGroup != tc.group {
			t.Fatal(tc, exp)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		c, err := e.DialTarget(ctx, pipeline.Subject{}, "tcp", tc.host+":80")
		if c != nil {
			c.Close()
		}
		if tc.outcome != "routed" && (err == nil || !strings.Contains(err.Error(), exp.ExecutionError)) {
			t.Fatal(exp, err)
		}
		if tc.outcome == "routed" && e.RecentEvents(1)[0].Outbound != exp.TargetOutbound {
			t.Fatal(exp, e.RecentEvents(1))
		}
	}
}
