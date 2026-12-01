package pool

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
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
