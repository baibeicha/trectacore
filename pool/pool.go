// Package pool implements load balancing, sticky sessions, EWMA latency
// tracking, and temporary error quarantine across multiple outbound Dialers.
package pool

import (
	"container/list"
	"context"
	"errors"
	"hash/fnv"
	"io"
	"iter"
	"math"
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
	StrategySelect         Strategy = "select"
	StrategyURLTest        Strategy = "url-test"
	StrategyFallback       Strategy = "fallback"
)

// ErrNoMembers is returned when a pool has no configured outbound members.
var ErrNoMembers = errors.New("pool: no members configured")

// ErrPacketUnsupported is returned when no pool member implements transport.PacketDialer.
var ErrPacketUnsupported = errors.New("pool: no member supports packet dialing")

const (
	defaultMaxStickyEntries = 4096
)

// MemberSpec defines a single outbound member in a Pool.
type MemberSpec struct {
	Name   string
	Dialer transport.Dialer
}

// Options configures pool balancing and quarantine thresholds.
type Options struct {
	Strategy      Strategy
	Selected      string
	Tolerance     time.Duration
	StickyTTL     time.Duration
	Cooldown      time.Duration
	FailThreshold int
}

// MemberHealth reports the live health and latency state of a single pool member.
type MemberHealth struct {
	Name             string    `json:"name"`
	LatencyMS        int64     `json:"latency_ms"`
	Active           bool      `json:"active"`
	Healthy          bool      `json:"healthy"`
	ConsecFailures   int64     `json:"consec_failures"`
	QuarantinedUntil time.Time `json:"quarantined_until,omitempty"`
}

// PoolStatus is a thread-safe snapshot of a Pool's strategy, selection, leader, and member health.
type PoolStatus struct {
	Strategy string         `json:"strategy"`
	Selected string         `json:"selected,omitempty"`
	Leader   string         `json:"leader"`
	Members  []MemberHealth `json:"members"`
}

type memberState struct {
	name            string
	dialer          transport.Dialer
	ewmaLatencyNs   atomic.Int64
	activeLatencyNs atomic.Int64
	lastChecked     atomic.Int64 // UnixNano
	consecFailures  atomic.Int64
	quarantineUntil atomic.Int64 // UnixNano
}

type stickyEntry struct {
	position  *list.Element
	memberIdx int
	expiresAt int64
}

// Pool distributes dials across member Dialers with passive quarantine support.
type Pool struct {
	strategy      Strategy
	stickyTTL     time.Duration
	cooldown      time.Duration
	tolerance     time.Duration
	failThreshold int64
	members       []*memberState
	rr            atomic.Uint64

	selectedMu sync.RWMutex
	selected   string

	stickyMu    sync.RWMutex
	sticky      map[string]stickyEntry
	stickyOrder list.List
	now         func() time.Time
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
	tolerance := opts.Tolerance
	if tolerance <= 0 {
		tolerance = 50 * time.Millisecond
	}

	states := make([]*memberState, len(members))
	selected := ""
	for i, m := range members {
		states[i] = &memberState{
			name:   m.Name,
			dialer: m.Dialer,
		}
		if opts.Selected != "" && m.Name == opts.Selected {
			selected = m.Name
		}
	}
	if selected == "" && strategy == StrategySelect {
		selected = states[0].name
	}

	return &Pool{
		strategy:      strategy,
		stickyTTL:     opts.StickyTTL,
		cooldown:      opts.Cooldown,
		tolerance:     tolerance,
		failThreshold: failThresh,
		members:       states,
		selected:      selected,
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
		if ctx != nil && ctx.Err() != nil {
			return nil, p.members[idx].name, ctx.Err()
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
		if ctx != nil && ctx.Err() != nil {
			return nil, m.name, ctx.Err()
		}
		start := p.now()
		pc, err := pd.DialPacket(ctx, addr)
		if err == nil && pc == nil {
			err = errors.New("pool: nil packet connection")
		}
		if err != nil && ctx != nil && ctx.Err() != nil {
			return nil, m.name, ctx.Err()
		}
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

// SetSelected atomically switches the chosen member if name exists in the pool.
func (p *Pool) SetSelected(name string) bool {
	for _, m := range p.members {
		if m.name == name {
			p.selectedMu.Lock()
			p.selected = name
			p.selectedMu.Unlock()
			return true
		}
	}
	return false
}

func (p *Pool) getSelected() string {
	p.selectedMu.RLock()
	sel := p.selected
	p.selectedMu.RUnlock()
	return sel
}

// UpdateLatency records an active probe result for a single member, clearing
// quarantine on success or quarantining the member on failure.
func (p *Pool) UpdateLatency(name string, rtt time.Duration, ok bool) {
	now := p.now()
	nowNano := now.UnixNano()
	for _, m := range p.members {
		if m.name != name {
			continue
		}
		m.lastChecked.Store(nowNano)
		if ok {
			ns := rtt.Nanoseconds()
			if ns <= 0 {
				ns = 1
			}
			m.activeLatencyNs.Store(ns)
			m.consecFailures.Store(0)
			m.quarantineUntil.Store(0)
		} else {
			m.consecFailures.Add(1)
			m.quarantineUntil.Store(now.Add(p.cooldown).UnixNano())
		}
		return
	}
}

// UpdateBatch updates active probe results for all members at once and, for
// StrategyURLTest, applies tolerance hysteresis before switching the leader.
func (p *Pool) UpdateBatch(latencies map[string]time.Duration, dead map[string]bool) {
	now := p.now()
	nowNano := now.UnixNano()
	for _, m := range p.members {
		if dead[m.name] {
			m.lastChecked.Store(nowNano)
			m.consecFailures.Add(1)
			m.quarantineUntil.Store(now.Add(p.cooldown).UnixNano())
			continue
		}
		if rtt, hasLat := latencies[m.name]; hasLat {
			m.lastChecked.Store(nowNano)
			ns := rtt.Nanoseconds()
			if ns <= 0 {
				ns = 1
			}
			m.activeLatencyNs.Store(ns)
			m.consecFailures.Store(0)
			m.quarantineUntil.Store(0)
		}
	}

	if p.strategy != StrategyURLTest {
		return
	}

	var bestIdx = -1
	var bestLat int64 = math.MaxInt64
	for i, m := range p.members {
		if m.quarantineUntil.Load() > nowNano {
			continue
		}
		lat := effectiveLatencyNs(m)
		if lat > 0 && lat < bestLat {
			bestLat = lat
			bestIdx = i
		}
	}
	if bestIdx < 0 {
		return
	}

	p.selectedMu.Lock()
	defer p.selectedMu.Unlock()

	if p.selected != "" {
		for _, m := range p.members {
			if m.name == p.selected {
				if m.quarantineUntil.Load() <= nowNano {
					curLat := effectiveLatencyNs(m)
					if curLat > 0 && bestLat+p.tolerance.Nanoseconds() >= curLat {
						return
					}
				}
				break
			}
		}
	}
	p.selected = p.members[bestIdx].name
}

// Leader returns the currently active member name for the pool's strategy.
func (p *Pool) Leader() string {
	if len(p.members) == 0 {
		return ""
	}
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
	if len(healthy) == 0 {
		return p.members[earliestIdx].name
	}

	switch p.strategy {
	case StrategySelect:
		if idx := p.healthySelectedIdx(healthy); idx >= 0 {
			return p.members[idx].name
		}
		return p.members[healthy[0]].name

	case StrategyFallback:
		return p.members[healthy[0]].name

	case StrategyURLTest:
		if idx := p.healthySelectedIdx(healthy); idx >= 0 {
			return p.members[idx].name
		}
		return p.members[p.lowestActiveLatencyIdx(healthy)].name

	case StrategyLeastLatency:
		return p.members[p.lowestEWMALatencyIdx(healthy)].name

	default:
		return p.members[healthy[0]].name
	}
}

// Status returns a thread-safe snapshot of the pool's strategy, selection,
// active leader, and per-member health metrics.
func (p *Pool) Status() PoolStatus {
	nowNano := p.now().UnixNano()
	leader := p.Leader()
	selected := p.getSelected()
	members := make([]MemberHealth, len(p.members))
	for i, m := range p.members {
		until := m.quarantineUntil.Load()
		healthy := until <= nowNano
		var qTime time.Time
		if !healthy {
			qTime = time.Unix(0, until)
		}
		latNs := effectiveLatencyNs(m)
		var latMS int64
		if latNs > 0 {
			latMS = latNs / int64(time.Millisecond)
			if latMS == 0 {
				latMS = 1
			}
		}
		members[i] = MemberHealth{
			Name:             m.name,
			LatencyMS:        latMS,
			Active:           m.name == leader,
			Healthy:          healthy,
			ConsecFailures:   m.consecFailures.Load(),
			QuarantinedUntil: qTime,
		}
	}
	return PoolStatus{
		Strategy: string(p.strategy),
		Selected: selected,
		Leader:   leader,
		Members:  members,
	}
}

func effectiveLatencyNs(m *memberState) int64 {
	if lat := m.activeLatencyNs.Load(); lat > 0 {
		return lat
	}
	return m.ewmaLatencyNs.Load()
}

func (p *Pool) healthySelectedIdx(healthy []int) int {
	sel := p.getSelected()
	if sel == "" {
		return -1
	}
	for _, idx := range healthy {
		if p.members[idx].name == sel {
			return idx
		}
	}
	return -1
}

func (p *Pool) lowestActiveLatencyIdx(healthy []int) int {
	best := healthy[0]
	bestLat := int64(math.MaxInt64)
	if l := effectiveLatencyNs(p.members[best]); l > 0 {
		bestLat = l
	}
	for _, idx := range healthy[1:] {
		lat := effectiveLatencyNs(p.members[idx])
		if lat > 0 && lat < bestLat {
			best = idx
			bestLat = lat
		}
	}
	return best
}

func (p *Pool) lowestEWMALatencyIdx(healthy []int) int {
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
}

func (p *Pool) pickIndex(key string) int {
	nowNano := p.now().UnixNano()
	if p.strategy == StrategyFallback {
		for i, m := range p.members {
			if m.quarantineUntil.Load() <= nowNano {
				return i
			}
		}
	}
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
	case StrategySelect:
		if idx := p.healthySelectedIdx(healthy); idx >= 0 {
			return idx
		}
		return healthy[0]

	case StrategyFallback:
		return healthy[0]

	case StrategyURLTest:
		if idx := p.healthySelectedIdx(healthy); idx >= 0 {
			return idx
		}
		return p.lowestActiveLatencyIdx(healthy)

	case StrategyLeastLatency:
		return p.lowestEWMALatencyIdx(healthy)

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

// Defer scanning backup members until the primary actually fails.
func (p *Pool) candidateIndices(key string) iter.Seq2[int, int] {
	return func(yield func(int, int) bool) {
		primary := p.pickIndex(key)
		now := p.now().UnixNano()
		if !yield(0, primary) {
			return
		}
		rank := 1
		for off := 1; off < len(p.members); off++ {
			idx := (primary + off) % len(p.members)
			if p.members[idx].quarantineUntil.Load() <= now {
				if !yield(rank, idx) {
					return
				}
				rank++
			}
		}
	}
}

func (p *Pool) setSticky(key string, memberIdx int, nowNano int64) {
	p.stickyMu.Lock()
	defer p.stickyMu.Unlock()
	// All entries have the same TTL, so insertion order also orders expiry.
	var pos *list.Element
	if old, ok := p.sticky[key]; ok {
		pos = old.position
		p.stickyOrder.MoveToBack(pos)
	} else {
		if len(p.sticky) >= defaultMaxStickyEntries {
			pos = p.stickyOrder.Front()
			delete(p.sticky, pos.Value.(string))
			pos.Value = key
			p.stickyOrder.MoveToBack(pos)
		} else {
			pos = p.stickyOrder.PushBack(key)
		}
	}
	p.sticky[key] = stickyEntry{position: pos, memberIdx: memberIdx, expiresAt: nowNano + p.stickyTTL.Nanoseconds()}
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
