// Package pool implements load balancing, sticky sessions, EWMA latency
// tracking, and temporary error quarantine across multiple outbound Dialers.
package pool

import (
	"context"
	"errors"
	"hash/fnv"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/baibeicha/trectacore/transport"
)

// Strategy determines how the pool selects an upstream member.
type Strategy string

const (
	StrategyRoundRobin     Strategy = "round-robin"
	StrategyLeastLatency   Strategy = "least-latency"
	StrategyConsistentHash Strategy = "consistent-hash"
	StrategyStickySession  Strategy = "sticky-session"
)

// ErrNoMembers is returned when a pool has no configured outbound members.
var ErrNoMembers = errors.New("pool: no members configured")

// ErrPacketUnsupported is returned when no pool member implements transport.PacketDialer.
var ErrPacketUnsupported = errors.New("pool: no member supports packet dialing")

const (
	defaultMaxStickyEntries = 4096
	stickyEvictInterval     = 64
)

// MemberSpec defines a single outbound member in a Pool.
type MemberSpec struct {
	Name   string
	Dialer transport.Dialer
}

// Options configures pool balancing and quarantine thresholds.
type Options struct {
	Strategy      Strategy
	StickyTTL     time.Duration
	Cooldown      time.Duration
	FailThreshold int
}

type memberState struct {
	name            string
	dialer          transport.Dialer
	ewmaLatencyNs   atomic.Int64
	consecFailures  atomic.Int64
	quarantineUntil atomic.Int64 // UnixNano
}

type stickyEntry struct {
	memberIdx int
	expiresAt int64
}

// Pool distributes dials across member Dialers with passive quarantine support.
type Pool struct {
	strategy      Strategy
	stickyTTL     time.Duration
	cooldown      time.Duration
	failThreshold int64
	members       []*memberState
	rr            atomic.Uint64

	stickyMu     sync.RWMutex
	sticky       map[string]stickyEntry
	stickyWrites uint64
	now          func() time.Time
}

var (
	_ transport.PacketDialer = (*Pool)(nil)
	_ io.Closer              = (*Pool)(nil)
)

// New creates a Pool from member specs and options.
func New(members []MemberSpec, opts Options) (*Pool, error) {
	if len(members) == 0 {
		return nil, ErrNoMembers
	}
	strategy := Strategy(strings.ToLower(strings.TrimSpace(string(opts.Strategy))))
	if strategy == "" {
		strategy = StrategyRoundRobin
	}
	if opts.StickyTTL <= 0 {
		opts.StickyTTL = 10 * time.Minute
	}
	if opts.Cooldown <= 0 {
		opts.Cooldown = 30 * time.Second
	}
	failThresh := int64(opts.FailThreshold)
	if failThresh <= 0 {
		failThresh = 3
	}

	states := make([]*memberState, len(members))
	for i, m := range members {
		states[i] = &memberState{
			name:   m.Name,
			dialer: m.Dialer,
		}
	}

	return &Pool{
		strategy:      strategy,
		stickyTTL:     opts.StickyTTL,
		cooldown:      opts.Cooldown,
		failThreshold: failThresh,
		members:       states,
		sticky:        make(map[string]stickyEntry),
		now:           time.Now,
	}, nil
}

// DialContext satisfies transport.Dialer using the target addr as the routing key.
func (p *Pool) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, _, err := p.DialWithKey(ctx, network, addr, addr)
	return conn, err
}

// DialWithKey dials through a selected pool member and returns the member name used.
// If the picked member fails, it retries other healthy (non-quarantined) members once.
func (p *Pool) DialWithKey(ctx context.Context, network, addr, key string) (net.Conn, string, error) {
	candidates := p.candidateIndices(key)
	var lastErr error
	var lastName string

	for i, idx := range candidates {
		if i > 0 && ctx != nil && ctx.Err() != nil {
			break
		}
		m := p.members[idx]
		start := p.now()
		conn, err := m.dialer.DialContext(ctx, network, addr)
		if err == nil {
			p.recordSuccess(m, p.now().Sub(start))
			if i > 0 && p.strategy == StrategyStickySession && key != "" {
				p.setSticky(key, idx, p.now().UnixNano())
			}
			return conn, m.name, nil
		}
		p.recordFailure(m)
		lastErr = err
		lastName = m.name
	}
	return nil, lastName, lastErr
}

// DialPacket satisfies transport.PacketDialer using the target addr as the routing key.
func (p *Pool) DialPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	pc, _, err := p.DialPacketWithKey(ctx, addr, addr)
	return pc, err
}

// DialPacketWithKey opens a packet association through a selected pool member and
// returns the member name used. If the picked member fails, it retries other healthy
// members once before failing.
func (p *Pool) DialPacketWithKey(ctx context.Context, addr, key string) (net.PacketConn, string, error) {
	candidates := p.candidateIndices(key)
	var lastErr error
	var lastName string
	sawPacketDialer := false

	for i, idx := range candidates {
		m := p.members[idx]
		pd, ok := m.dialer.(transport.PacketDialer)
		if !ok {
			continue
		}
		sawPacketDialer = true
		if i > 0 && ctx != nil && ctx.Err() != nil {
			break
		}
		start := p.now()
		pc, err := pd.DialPacket(ctx, addr)
		if err == nil {
			p.recordSuccess(m, p.now().Sub(start))
			if i > 0 && p.strategy == StrategyStickySession && key != "" {
				p.setSticky(key, idx, p.now().UnixNano())
			}
			return pc, m.name, nil
		}
		p.recordFailure(m)
		lastErr = err
		lastName = m.name
	}
	if !sawPacketDialer {
		return nil, "", ErrPacketUnsupported
	}
	return nil, lastName, lastErr
}

// Close closes any member dialers implementing io.Closer.
func (p *Pool) Close() error {
	var errs []error
	for _, m := range p.members {
		if c, ok := m.dialer.(io.Closer); ok {
			if err := c.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// IsHealthy reports whether the named pool member is currently outside quarantine.
func (p *Pool) IsHealthy(name string) bool {
	nowNano := p.now().UnixNano()
	for _, m := range p.members {
		if m.name == name {
			return m.quarantineUntil.Load() <= nowNano
		}
	}
	return false
}

func (p *Pool) pickIndex(key string) int {
	nowNano := p.now().UnixNano()
	healthy := make([]int, 0, len(p.members))
	earliestIdx := 0
	earliestUntil := p.members[0].quarantineUntil.Load()

	for i, m := range p.members {
		until := m.quarantineUntil.Load()
		if until <= nowNano {
			healthy = append(healthy, i)
		} else if until < earliestUntil {
			earliestUntil = until
			earliestIdx = i
		}
	}

	// If every member is temporarily quarantined, fall back to the one closest to recovery.
	if len(healthy) == 0 {
		return earliestIdx
	}

	switch p.strategy {
	case StrategyLeastLatency:
		best := healthy[0]
		bestLat := p.members[best].ewmaLatencyNs.Load()
		for _, idx := range healthy[1:] {
			lat := p.members[idx].ewmaLatencyNs.Load()
			if lat < bestLat {
				best = idx
				bestLat = lat
			}
		}
		return best

	case StrategyConsistentHash:
		return healthy[hashKey(key)%uint64(len(healthy))]

	case StrategyStickySession:
		if key != "" {
			p.stickyMu.RLock()
			entry, ok := p.sticky[key]
			p.stickyMu.RUnlock()
			if ok && entry.expiresAt > nowNano && p.members[entry.memberIdx].quarantineUntil.Load() <= nowNano {
				return entry.memberIdx
			}
			chosen := healthy[hashKey(key)%uint64(len(healthy))]
			p.setSticky(key, chosen, nowNano)
			return chosen
		}
		fallthrough

	default: // StrategyRoundRobin
		n := p.rr.Add(1) - 1
		return healthy[n%uint64(len(healthy))]
	}
}

func (p *Pool) candidateIndices(key string) []int {
	primary := p.pickIndex(key)
	n := len(p.members)
	if n <= 1 {
		return []int{primary}
	}
	nowNano := p.now().UnixNano()
	candidates := make([]int, 1, n)
	candidates[0] = primary
	for off := 1; off < n; off++ {
		idx := (primary + off) % n
		if p.members[idx].quarantineUntil.Load() <= nowNano {
			candidates = append(candidates, idx)
		}
	}
	return candidates
}

func (p *Pool) setSticky(key string, memberIdx int, nowNano int64) {
	p.stickyMu.Lock()
	p.stickyWrites++
	if p.stickyWrites%stickyEvictInterval == 0 || len(p.sticky) >= defaultMaxStickyEntries {
		for k, entry := range p.sticky {
			if entry.expiresAt <= nowNano {
				delete(p.sticky, k)
			}
		}
		if len(p.sticky) >= defaultMaxStickyEntries {
			toDrop := len(p.sticky) - defaultMaxStickyEntries + 1
			for k := range p.sticky {
				if k == key {
					continue
				}
				delete(p.sticky, k)
				toDrop--
				if toDrop <= 0 {
					break
				}
			}
		}
	}
	p.sticky[key] = stickyEntry{
		memberIdx: memberIdx,
		expiresAt: nowNano + p.stickyTTL.Nanoseconds(),
	}
	p.stickyMu.Unlock()
}

func (p *Pool) recordSuccess(m *memberState, latency time.Duration) {
	m.consecFailures.Store(0)
	m.quarantineUntil.Store(0)

	sample := latency.Nanoseconds()
	if sample <= 0 {
		sample = 1
	}
	for {
		prev := m.ewmaLatencyNs.Load()
		var next int64
		if prev == 0 {
			next = sample
		} else {
			// EWMA alpha = 0.25
			next = (prev*3 + sample) / 4
		}
		if m.ewmaLatencyNs.CompareAndSwap(prev, next) {
			return
		}
	}
}

func (p *Pool) recordFailure(m *memberState) {
	if m.consecFailures.Add(1) >= p.failThreshold {
		m.quarantineUntil.Store(p.now().Add(p.cooldown).UnixNano())
	}
}

func hashKey(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}
