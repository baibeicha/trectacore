// Package pipeline defines request metadata, caller identity (Subject),
// traffic telemetry events, thread-safe ring buffering, and event broadcasting.
package pipeline

import (
	"context"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type clientAddrContextKey struct{}

// WithClientAddr attaches the inbound peer address (ip:port) to ctx for
// downstream dialing, attribution, and audit telemetry.
func WithClientAddr(ctx context.Context, addr string) context.Context {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ctx
	}
	return context.WithValue(ctx, clientAddrContextKey{}, addr)
}

// ClientAddrFromContext extracts an inbound peer address attached via WithClientAddr.
func ClientAddrFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(clientAddrContextKey{}).(string)
	return v
}

// Subject represents an authenticated or tagged caller identity.
type Subject struct {
	ID         string            `json:"id"`
	Profile    string            `json:"profile,omitempty"`
	Pool       string            `json:"pool,omitempty"`
	StickyKey  string            `json:"sticky_key,omitempty"`
	AuthMethod string            `json:"auth_method,omitempty"`
	Tags       map[string]string `json:"tags,omitempty"`
}

// ParseUsernameRouting extracts structured routing directives from a proxy
// username string such as "profile~work.pool~de.sticky~tab7" while staying
// backwards-compatible with plain usernames like "billing-service".
func ParseUsernameRouting(raw string) Subject {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Subject{}
	}
	if !strings.Contains(raw, "~") {
		return Subject{
			ID:         raw,
			Profile:    raw,
			AuthMethod: "username",
		}
	}

	subj := Subject{
		AuthMethod: "username-tags",
		Tags:       make(map[string]string),
	}
	for _, part := range strings.Split(raw, ".") {
		k, v, ok := strings.Cut(part, "~")
		if !ok || k == "" || v == "" {
			continue
		}
		switch strings.ToLower(k) {
		case "id":
			subj.ID = v
		case "profile":
			subj.Profile = v
		case "pool":
			subj.Pool = v
		case "sticky":
			subj.StickyKey = v
		default:
			subj.Tags[k] = v
		}
	}
	if subj.ID == "" {
		if subj.Profile != "" {
			subj.ID = subj.Profile
		} else {
			subj.ID = raw
		}
	}
	return subj
}

// RequestMeta describes the inbound request or connection entering trectacore.
type RequestMeta struct {
	ID          string    `json:"id"`
	Protocol    string    `json:"protocol"`
	Method      string    `json:"method,omitempty"`
	Host        string    `json:"host"`
	Port        uint16    `json:"port"`
	Path        string    `json:"path,omitempty"`
	Subject     Subject   `json:"subject"`
	ClientAddr  string    `json:"client_addr,omitempty"`
	ProcessPID  uint32    `json:"process_pid,omitempty"`
	ProcessName string    `json:"process_name,omitempty"`
	ProcessPath string    `json:"process_path,omitempty"`
	StartedAt   time.Time `json:"started_at"`
}

const (
	// EventStateOpen indicates an active connection that just opened (before close stats arrive).
	EventStateOpen = "open"
	// EventStateClosed indicates a completed connection carrying final byte/duration totals.
	EventStateClosed = "closed"
)

// TrafficEvent captures the state or final outcome of a proxied request or connection.
type TrafficEvent struct {
	HeaderDuration time.Duration `json:"header_duration,omitempty"`
	Request        RequestMeta   `json:"request"`
	Outbound       string        `json:"outbound"`
	TargetIP       string        `json:"target_ip,omitempty"`
	StatusCode     int           `json:"status_code,omitempty"`
	Duration       time.Duration `json:"duration"`
	BytesIn        int64         `json:"bytes_in"`
	BytesOut       int64         `json:"bytes_out"`
	Error          string        `json:"error,omitempty"`
	BlockedReason  string        `json:"blocked_reason,omitempty"`
	State          string        `json:"state,omitempty"`
}

// RingBuffer stores the most recent TrafficEvents in memory with fixed capacity.
type RingBuffer struct {
	positions map[string]int
	mu        sync.RWMutex
	buf       []TrafficEvent
	head      int
	full      bool
}

// NewRingBuffer creates a RingBuffer holding up to capacity events.
// When capacity <= 0, events are discarded without allocating storage.
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		return &RingBuffer{}
	}
	return &RingBuffer{
		buf: make([]TrafficEvent, capacity), positions: make(map[string]int),
	}
}

// Push records a copy of ev into the ring buffer, updating an existing entry in place
// when Request.ID matches (e.g., transitioning "open" -> "closed"), or overwriting the
// oldest entry when full.
func (rb *RingBuffer) Push(ev TrafficEvent) {
	if rb == nil {
		return
	}
	ev.Request.Subject = cloneSubject(ev.Request.Subject)

	rb.mu.Lock()
	if len(rb.buf) == 0 {
		rb.mu.Unlock()
		return
	}
	if id := ev.Request.ID; id != "" {
		if pos, ok := rb.positions[id]; ok {
			rb.buf[pos] = ev
			rb.mu.Unlock()
			return
		}
	}
	delete(rb.positions, rb.buf[rb.head].Request.ID)
	if ev.Request.ID != "" {
		rb.positions[ev.Request.ID] = rb.head
	}
	rb.buf[rb.head] = ev
	rb.head = (rb.head + 1) % len(rb.buf)
	if rb.head == 0 {
		rb.full = true
	}
	rb.mu.Unlock()
}

// List returns up to limit events in chronological order (oldest first).
// If limit <= 0, all stored events are returned.
func (rb *RingBuffer) List(limit int) []TrafficEvent {
	if rb == nil {
		return nil
	}
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	total := rb.head
	start := 0
	if rb.full {
		total = len(rb.buf)
		start = rb.head
	}
	if total == 0 {
		return nil
	}
	if limit > 0 && limit < total {
		start = (start + (total - limit)) % len(rb.buf)
		total = limit
	}

	out := make([]TrafficEvent, total)
	for i := range total {
		idx := (start + i) % len(rb.buf)
		out[i] = rb.buf[idx]
		out[i].Request.Subject = cloneSubject(out[i].Request.Subject)
	}
	return out
}

// Len returns the number of events currently stored.
func (rb *RingBuffer) Len() int {
	if rb == nil {
		return 0
	}
	rb.mu.RLock()
	defer rb.mu.RUnlock()
	if rb.full {
		return len(rb.buf)
	}
	return rb.head
}

func cloneSubject(s Subject) Subject {
	if s.Tags != nil {
		s.Tags = maps.Clone(s.Tags)
	}
	return s
}

// EventHub broadcasts TrafficEvents to live subscribers without blocking callers.
type EventHub struct {
	losses  map[uint64]*atomic.Uint64
	done    chan struct{}
	mu      sync.RWMutex
	nextID  uint64
	subs    map[uint64]chan TrafficEvent
	closed  atomic.Bool
	dropped atomic.Uint64
}

// NewEventHub initializes a broadcast hub for live TrafficEvent streams.
func NewEventHub() *EventHub {
	return &EventHub{losses: make(map[uint64]*atomic.Uint64),
		done: make(chan struct{}), subs: make(map[uint64]chan TrafficEvent),
	}
}

// Subscribe returns a buffered channel receiving future TrafficEvents until ctx is canceled.
func (h *EventHub) Subscribe(ctx context.Context, bufSize int) <-chan TrafficEvent {
	ch, _ := h.SubscribeMeasured(ctx, bufSize)
	return ch
}

func (h *EventHub) SubscribeMeasured(ctx context.Context, bufSize int) (<-chan TrafficEvent, func() uint64) {
	dropped := new(atomic.Uint64)
	if bufSize <= 0 {
		bufSize = 64
	}
	ch := make(chan TrafficEvent, bufSize)
	if h == nil || h.closed.Load() {
		close(ch)
		return ch, dropped.Load
	}

	h.mu.Lock()
	if h.closed.Load() {
		h.mu.Unlock()
		close(ch)
		return ch, dropped.Load
	}
	h.nextID++
	id := h.nextID
	h.subs[id] = ch
	h.losses[id] = dropped
	h.mu.Unlock()

	go func() {
		select {
		case <-ctx.Done():
		case <-h.done:
			return
		}
		h.mu.Lock()
		if sub, ok := h.subs[id]; ok {
			delete(h.subs, id)
			delete(h.losses, id)
			close(sub)
		}
		h.mu.Unlock()
	}()

	return ch, dropped.Load
}

// Publish sends ev to all active subscribers, dropping for slow consumers so data paths never stall.
func (h *EventHub) Publish(ev TrafficEvent) {
	if h == nil || h.closed.Load() {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for id, ch := range h.subs {
		evCopy := ev
		evCopy.Request.Subject = cloneSubject(ev.Request.Subject)
		select {
		case ch <- evCopy:
		default:
			h.dropped.Add(1)
			h.losses[id].Add(1)
		}
	}
}

// Dropped returns the total number of subscriber deliveries dropped because a
// subscriber channel was full.
func (h *EventHub) Dropped() uint64 {
	if h == nil {
		return 0
	}
	return h.dropped.Load()
}

// Close disconnects all active subscribers.
func (h *EventHub) Close() {
	if h == nil || !h.closed.CompareAndSwap(false, true) {
		return
	}
	h.mu.Lock()
	close(h.done)
	for id, ch := range h.subs {
		delete(h.subs, id)
		delete(h.losses, id)
		close(ch)
	}
	h.mu.Unlock()
}

// Resize preserves the newest events and rebuilds their position index.
func (rb *RingBuffer) Resize(capacity int) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if len(rb.buf) == capacity {
		return
	}
	next := NewRingBuffer(capacity)
	total := rb.head
	if rb.full {
		total = len(rb.buf)
	}
	for i := min(total, capacity); i > 0; i-- {
		next.Push(rb.buf[(rb.head-i+len(rb.buf))%len(rb.buf)])
	}
	rb.buf, rb.positions, rb.head, rb.full = next.buf, next.positions, next.head, next.full
}

type processKey struct{}
type Process struct {
	PID        uint32
	Name, Path string
}

func WithProcess(ctx context.Context, p Process) context.Context {
	return context.WithValue(ctx, processKey{}, p)
}
func ProcessFromContext(ctx context.Context) (Process, bool) {
	if ctx == nil {
		return Process{}, false
	}
	p, ok := ctx.Value(processKey{}).(Process)
	return p, ok
}
