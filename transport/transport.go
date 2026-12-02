// Package transport defines pluggable outbound Dialer interfaces, a built-in
// SSRF-protected direct dialer, and a transport registry for protocol modules.
package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/ssrf"
)

// ErrBlocked is returned by the "block" outbound transport.
var ErrBlocked = errors.New("transport: destination blocked by route")

// Dialer establishes outbound TCP/UDP connections.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Spec carries generic configuration values passed to transport factories.
type Spec struct {
	Name               string
	Type               string
	Addr               string
	LocalAddr          string
	Username           string
	Password           string
	Bearer             string
	TLS                bool
	ServerName         string
	InsecureSkipVerify bool
	Timeout            time.Duration
	Guard              *ssrf.Guard
	Control            func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
}

// Factory constructs a Dialer from a transport Spec.
type Factory func(spec Spec) (Dialer, error)

// DirectDialer connects directly to target hosts while enforcing SSRF policies.
type DirectDialer struct {
	dialer   net.Dialer
	resolver dns.Resolver
}

// NewDirectDialer creates a DirectDialer protected by guard.
func NewDirectDialer(spec Spec) (*DirectDialer, error) {
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	var localAddr net.Addr
	if strings.TrimSpace(spec.LocalAddr) != "" {
		ip := net.ParseIP(strings.TrimSpace(spec.LocalAddr))
		if ip == nil {
			return nil, fmt.Errorf("transport: invalid local_addr %q", spec.LocalAddr)
		}
		localAddr = &net.TCPAddr{IP: ip}
	}

	d := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		LocalAddr: localAddr,
	}
	if spec.Control != nil {
		d.Control = spec.Control
	} else if spec.Guard != nil {
		d.Control = spec.Guard.DialerControl()
	}

	return &DirectDialer{
		dialer:   d,
		resolver: spec.Resolver,
	}, nil
}

// DialContext opens a direct socket connection after enforcing SSRF controls.
func (d *DirectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.resolver == nil {
		return d.dialer.DialContext(ctx, network, addr)
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return d.dialer.DialContext(ctx, network, addr)
	}
	if ip := net.ParseIP(host); ip != nil {
		return d.dialer.DialContext(ctx, network, addr)
	}

	ipNet := "ip"
	switch strings.ToLower(network) {
	case "tcp4", "udp4":
		ipNet = "ip4"
	case "tcp6", "udp6":
		ipNet = "ip6"
	}

	addrs, err := d.resolver.LookupIP(ctx, ipNet, host)
	if err != nil {
		return nil, err
	}

	var firstErr error
	for _, ip := range addrs {
		target := net.JoinHostPort(ip.String(), port)
		conn, dialErr := d.dialer.DialContext(ctx, network, target)
		if dialErr == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = dialErr
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, fmt.Errorf("transport: no addresses resolved for %q", host)
}

// BlockDialer rejects all connection attempts.
type BlockDialer struct{}

// DialContext always returns ErrBlocked.
func (BlockDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, ErrBlocked
}

// Registry maps transport type names (e.g. "direct", "socks5", "wireguard") to factories.
type Registry struct {
	mu        sync.RWMutex
	factories map[string]Factory
}

// NewRegistry returns a Registry pre-populated with built-in "direct" and "block" transports.
func NewRegistry() *Registry {
	r := &Registry{
		factories: make(map[string]Factory),
	}
	r.Register("direct", func(spec Spec) (Dialer, error) {
		return NewDirectDialer(spec)
	})
	r.Register("block", func(Spec) (Dialer, error) {
		return BlockDialer{}, nil
	})
	return r
}

// Register adds or replaces a transport factory under typ.
func (r *Registry) Register(typ string, f Factory) {
	if r == nil || f == nil {
		return
	}
	r.mu.Lock()
	r.factories[strings.ToLower(strings.TrimSpace(typ))] = f
	r.mu.Unlock()
}

// Build instantiates a Dialer for spec.Type.
func (r *Registry) Build(spec Spec) (Dialer, error) {
	if r == nil {
		return nil, errors.New("transport: nil registry")
	}
	r.mu.RLock()
	f, ok := r.factories[strings.ToLower(strings.TrimSpace(spec.Type))]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("transport: unsupported outbound type %q", spec.Type)
	}
	return f(spec)
}
