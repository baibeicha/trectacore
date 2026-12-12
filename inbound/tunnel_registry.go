package inbound

import (
	"context"
	"net"
	"strings"
	"sync"
)

type tunnelEntry struct {
	tenantID string
	host     string
	closeFn  func(reason string)
}

// TunnelRegistry tracks active long-lived proxy tunnels for graceful drain on
// shutdown and immediate per-tenant/per-host revocation.
type TunnelRegistry struct {
	mu      sync.Mutex
	closed  bool
	nextID  uint64
	tunnels map[uint64]tunnelEntry
	emptyCh chan struct{}
}

// NewTunnelRegistry creates an empty TunnelRegistry.
func NewTunnelRegistry() *TunnelRegistry {
	return &TunnelRegistry{
		tunnels: make(map[uint64]tunnelEntry),
	}
}

// Register adds an active tunnel to the registry and returns an idempotent
// unregister function that should be deferred when the tunnel finishes.
// If the registry is already closed/drained, closeFn is invoked immediately with
// reason "server_drain".
func (r *TunnelRegistry) Register(tenantID, host string, closeFn func(reason string)) func() {
	if r == nil {
		return func() {}
	}
	normTenant := strings.TrimSpace(tenantID)
	normHost := normalizeTunnelHost(host)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		if closeFn != nil {
			closeFn("server_drain")
		}
		return func() {}
	}
	if r.tunnels == nil {
		r.tunnels = make(map[uint64]tunnelEntry)
	}
	r.nextID++
	id := r.nextID
	r.tunnels[id] = tunnelEntry{
		tenantID: normTenant,
		host:     normHost,
		closeFn:  closeFn,
	}
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.tunnels, id)
			if len(r.tunnels) == 0 && r.emptyCh != nil {
				close(r.emptyCh)
				r.emptyCh = nil
			}
			r.mu.Unlock()
		})
	}
}

// RevokeTenant immediately closes all active tunnels matching tenantID and/or
// host (case-insensitive). Empty tenantID matches any tenant if host is set;
// empty host matches any host if tenantID is set. If both are empty, no
// tunnels are closed.
func (r *TunnelRegistry) RevokeTenant(tenantID, host string) int {
	if r == nil {
		return 0
	}
	normTenant := strings.TrimSpace(tenantID)
	normHost := normalizeTunnelHost(host)
	if normTenant == "" && normHost == "" {
		return 0
	}

	var toClose []func(string)
	r.mu.Lock()
	for id, entry := range r.tunnels {
		if normTenant != "" && entry.tenantID != normTenant {
			continue
		}
		if normHost != "" && entry.host != normHost {
			continue
		}
		delete(r.tunnels, id)
		if entry.closeFn != nil {
			toClose = append(toClose, entry.closeFn)
		}
	}
	if len(r.tunnels) == 0 && r.emptyCh != nil {
		close(r.emptyCh)
		r.emptyCh = nil
	}
	r.mu.Unlock()

	for _, fn := range toClose {
		fn("tenant_revoked")
	}
	return len(toClose)
}

// Drain waits for all active tunnels to finish until ctx is cancelled/expired,
// then force-closes any remaining tunnels with reason "server_drain".
func (r *TunnelRegistry) Drain(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	r.mu.Lock()
	if len(r.tunnels) == 0 {
		r.closed = true
		r.mu.Unlock()
		return nil
	}
	if r.emptyCh == nil {
		r.emptyCh = make(chan struct{})
	}
	waitCh := r.emptyCh
	r.mu.Unlock()

	select {
	case <-waitCh:
		r.mu.Lock()
		r.closed = true
		r.mu.Unlock()
		return nil
	case <-ctx.Done():
		var toClose []func(string)
		r.mu.Lock()
		r.closed = true
		for id, entry := range r.tunnels {
			delete(r.tunnels, id)
			if entry.closeFn != nil {
				toClose = append(toClose, entry.closeFn)
			}
		}
		if r.emptyCh != nil {
			close(r.emptyCh)
			r.emptyCh = nil
		}
		r.mu.Unlock()

		for _, fn := range toClose {
			fn("server_drain")
		}
		return ctx.Err()
	}
}

// ActiveCount returns the number of currently registered active tunnels.
func (r *TunnelRegistry) ActiveCount() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	n := len(r.tunnels)
	r.mu.Unlock()
	return n
}

func normalizeTunnelHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	return strings.ToLower(strings.TrimSpace(s))
}
