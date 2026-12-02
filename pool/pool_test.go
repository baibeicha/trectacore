package pool

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
)

type stubDialer struct {
	err error
}

func (s stubDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	if s.err != nil {
		return nil, s.err
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func TestPoolQuarantineAndStickySession(t *testing.T) {
	now := time.Unix(1000, 0)
	failErr := errors.New("upstream down")

	p, err := New([]MemberSpec{
		{Name: "m1", Dialer: stubDialer{err: failErr}},
		{Name: "m2", Dialer: stubDialer{}},
	}, Options{
		Strategy:      StrategyRoundRobin,
		FailThreshold: 2,
		Cooldown:      time.Minute,
	})
	if err != nil {
		t.Fatalf("pool.New: %v", err)
	}
	p.now = func() time.Time { return now }

	// Trigger enough failures on m1 to send it into quarantine.
	for range 4 {
		c, name, derr := p.DialWithKey(context.Background(), "tcp", "example.com:443", "k")
		if derr == nil && c != nil {
			_ = c.Close()
		}
		if name == "m2" && derr != nil {
			t.Fatalf("unexpected error on healthy m2: %v", derr)
		}
	}

	if p.IsHealthy("m1") {
		t.Fatal("expected m1 to be quarantined")
	}
	if !p.IsHealthy("m2") {
		t.Fatal("expected m2 to remain healthy")
	}

	// Next dials must skip quarantined m1 and land on m2.
	for range 3 {
		c, name, derr := p.DialWithKey(context.Background(), "tcp", "example.com:443", "k")
		if derr != nil {
			t.Fatalf("expected healthy m2 dial, got %v", derr)
		}
		_ = c.Close()
		if name != "m2" {
			t.Fatalf("expected quarantined m1 to be skipped, got %q", name)
		}
	}

	// Sticky session test on two healthy members.
	stickyPool, err := New([]MemberSpec{
		{Name: "a", Dialer: stubDialer{}},
		{Name: "b", Dialer: stubDialer{}},
	}, Options{
		Strategy:  StrategyStickySession,
		StickyTTL: time.Minute,
	})
	if err != nil {
		t.Fatalf("sticky New: %v", err)
	}

	c1, first, err := stickyPool.DialWithKey(context.Background(), "tcp", "example.com:443", "tab-42")
	if err != nil {
		t.Fatalf("sticky dial 1: %v", err)
	}
	_ = c1.Close()

	for range 5 {
		c, name, err := stickyPool.DialWithKey(context.Background(), "tcp", "example.com:443", "tab-42")
		if err != nil {
			t.Fatalf("sticky dial repeat: %v", err)
		}
		_ = c.Close()
		if name != first {
			t.Fatalf("expected sticky key to stick to %q, got %q", first, name)
		}
	}
}

type stubPacketDialer struct {
	err    error
	closed atomic.Bool
	dials  atomic.Int64
}

func (s *stubPacketDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	s.dials.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (s *stubPacketDialer) DialPacket(context.Context, string) (net.PacketConn, error) {
	s.dials.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

func (s *stubPacketDialer) Close() error {
	s.closed.Store(true)
	return nil
}

func TestPoolFailoverOnDialWithKey(t *testing.T) {
	failErr := errors.New("member down")
	m1 := &stubPacketDialer{err: failErr}
	m2 := &stubPacketDialer{}
	m3 := &stubPacketDialer{}

	p, err := New([]MemberSpec{
		{Name: "m1", Dialer: m1},
		{Name: "m2", Dialer: m2},
		{Name: "m3", Dialer: m3},
	}, Options{
		Strategy:      StrategyRoundRobin,
		FailThreshold: 3,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// First pick is m1 (which fails), so DialWithKey must fail over to m2 in the same call.
	c, name, err := p.DialWithKey(context.Background(), "tcp", "example.com:443", "k1")
	if err != nil {
		t.Fatalf("expected failover to succeed, got %v", err)
	}
	_ = c.Close()
	if name == "m1" || name == "" {
		t.Fatalf("expected failover away from m1, got %q", name)
	}

	// Verify all-failing pool returns error after trying each member once.
	allFail, err := New([]MemberSpec{
		{Name: "f1", Dialer: &stubPacketDialer{err: failErr}},
		{Name: "f2", Dialer: &stubPacketDialer{err: failErr}},
	}, Options{FailThreshold: 5})
	if err != nil {
		t.Fatalf("New allFail: %v", err)
	}
	if _, _, err := allFail.DialWithKey(context.Background(), "tcp", "example.com:443", "k"); !errors.Is(err, failErr) {
		t.Fatalf("expected failErr when all members fail, got %v", err)
	}
}

func TestPoolDialPacketAndClose(t *testing.T) {
	failErr := errors.New("udp down")
	m1 := &stubPacketDialer{err: failErr}
	m2 := stubDialer{} // does not implement transport.PacketDialer
	m3 := &stubPacketDialer{}

	p, err := New([]MemberSpec{
		{Name: "m1", Dialer: m1},
		{Name: "m2", Dialer: m2},
		{Name: "m3", Dialer: m3},
	}, Options{
		Strategy:      StrategyRoundRobin,
		FailThreshold: 3,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var _ transport.PacketDialer = p

	pc, name, err := p.DialPacketWithKey(context.Background(), "1.1.1.1:53", "client-1")
	if err != nil {
		t.Fatalf("DialPacketWithKey failed: %v", err)
	}
	_ = pc.Close()
	if name != "m3" {
		t.Fatalf("expected failover to m3, got %q", name)
	}

	// Pool with no PacketDialer members must return ErrPacketUnsupported.
	tcpOnly, err := New([]MemberSpec{{Name: "tcp", Dialer: stubDialer{}}}, Options{})
	if err != nil {
		t.Fatalf("New tcpOnly: %v", err)
	}
	if _, err := tcpOnly.DialPacket(context.Background(), "1.1.1.1:53"); !errors.Is(err, ErrPacketUnsupported) {
		t.Fatalf("expected ErrPacketUnsupported, got %v", err)
	}

	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !m1.closed.Load() || !m3.closed.Load() {
		t.Fatal("expected Close to close all io.Closer members")
	}
}

func TestPoolStickyBoundedEviction(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Unix(1000, 0)

	p, err := New([]MemberSpec{
		{Name: "a", Dialer: stubDialer{}},
		{Name: "b", Dialer: stubDialer{}},
	}, Options{
		Strategy:  StrategyStickySession,
		StickyTTL: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	p.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := range 1500 {
				if i%500 == 0 {
					nowMu.Lock()
					now = now.Add(200 * time.Millisecond)
					nowMu.Unlock()
				}
				c, _, err := p.DialWithKey(context.Background(), "tcp", "example.com:443", fmt.Sprintf("g%d-k%d", gid, i))
				if err != nil {
					t.Errorf("DialWithKey: %v", err)
					return
				}
				_ = c.Close()
			}
		}(g)
	}
	wg.Wait()

	p.stickyMu.RLock()
	size := len(p.sticky)
	p.stickyMu.RUnlock()
	if size > defaultMaxStickyEntries {
		t.Fatalf("expected sticky map size <= %d, got %d", defaultMaxStickyEntries, size)
	}
}
