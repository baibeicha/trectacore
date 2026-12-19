// Package transport defines pluggable outbound Dialer interfaces, a built-in
// SSRF-protected direct dialer, and a transport registry for protocol modules.
package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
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

// PacketDialer establishes outbound UDP/packet associations.
type PacketDialer interface {
	DialPacket(ctx context.Context, addr string) (net.PacketConn, error)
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
	PacketControl      func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
	BaseDialer         Dialer

	// Extended transport & tunneling fields (Phase 2).
	Transport    string
	Path         string
	HostHeader   string
	Headers      map[string]string
	ALPN         []string
	Fingerprint  string
	Method       string
	UUID         string
	Flow         string
	PublicKey    string
	PrivateKey   string
	Passphrase   string
	PreSharedKey string
	ShortID      string
	KnownHosts   string
	Endpoint     string
	LocalIPs     []string
	DNSServers   []string
	MTU          int
	KeepAlive    time.Duration
	Options      map[string]any
}

// Factory constructs a Dialer from a transport Spec.
type Factory func(spec Spec) (Dialer, error)

// DirectDialer connects directly to target hosts while enforcing SSRF policies.
type DirectDialer struct {
	dialer        net.Dialer
	packetControl func(network, address string, c syscall.RawConn) error
	localIP       net.IP
	guard         *ssrf.Guard
	resolver      dns.Resolver
}

// NewDirectDialer creates a DirectDialer protected by guard.
func NewDirectDialer(spec Spec) (*DirectDialer, error) {
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	var localIP net.IP
	var localAddr net.Addr
	if strings.TrimSpace(spec.LocalAddr) != "" {
		ip := net.ParseIP(strings.TrimSpace(spec.LocalAddr))
		if ip == nil {
			return nil, fmt.Errorf("transport: invalid local_addr %q", spec.LocalAddr)
		}
		localIP = ip
		localAddr = &net.TCPAddr{IP: ip}
	}

	d := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		LocalAddr: localAddr,
	}
	baseControl := spec.Control
	if baseControl == nil && spec.Guard != nil {
		baseControl = spec.Guard.DialerControl()
	}
	d.Control = localBindControl(len(localIP) > 0, baseControl)

	return &DirectDialer{
		dialer:        d,
		packetControl: spec.PacketControl,
		localIP:       localIP,
		guard:         spec.Guard,
		resolver:      spec.Resolver,
	}, nil
}

// DialPacket opens an unbound local UDP PacketConn honoring LocalAddr and PacketControl.
func (d *DirectDialer) DialPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	if d.guard != nil && strings.TrimSpace(addr) != "" {
		if err := d.checkPacketTarget(addr); err != nil {
			return nil, err
		}
	}
	laddr := ":0"
	if len(d.localIP) > 0 {
		laddr = net.JoinHostPort(d.localIP.String(), "0")
	}
	lc := net.ListenConfig{
		Control: localBindControl(len(d.localIP) > 0, d.packetControl),
	}
	var target *net.UDPAddr
	if addr != "" {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(host); err != nil {
			var ips []netip.Addr
			if d.resolver != nil {
				ips, err = d.resolver.LookupIP(ctx, "ip", host)
			} else {
				ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			}
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("direct: no addresses for %q", host)
			}
			ip = ips[0]
			if d.guard != nil {
				if err := d.checkPacketTarget(net.JoinHostPort(ip.String(), port)); err != nil {
					return nil, err
				}
			}
			target, err = net.ResolveUDPAddr("udp", net.JoinHostPort(ip.String(), port))
			if err != nil {
				return nil, err
			}
		}
	}
	pc, err := lc.ListenPacket(ctx, "udp", laddr)
	if err != nil || target == nil {
		return pc, err
	}
	return &domainPacketConn{PacketConn: pc, name: addr, target: target}, nil
}

func (d *DirectDialer) checkPacketTarget(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return d.guard.CheckAddrPort(ap)
	}
	if host, portStr, err := net.SplitHostPort(trimmed); err == nil {
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			if port, err := strconv.ParseUint(portStr, 10, 16); err == nil {
				return d.guard.CheckAddrPort(netip.AddrPortFrom(ip, uint16(port)))
			}
			return d.guard.CheckAddr(ip)
		}
	}
	if ip, err := netip.ParseAddr(strings.Trim(trimmed, "[]")); err == nil {
		return d.guard.CheckAddr(ip)
	}
	return nil
}

func (d *DirectDialer) dialerForNetwork(network string) net.Dialer {
	dialer := d.dialer
	if len(d.localIP) > 0 {
		switch strings.ToLower(strings.TrimSpace(network)) {
		case "udp", "udp4", "udp6":
			dialer.LocalAddr = &net.UDPAddr{IP: d.localIP}
		case "tcp", "tcp4", "tcp6":
			dialer.LocalAddr = &net.TCPAddr{IP: d.localIP}
		default:
			dialer.LocalAddr = nil
		}
	}
	return dialer
}

// DialContext opens a direct socket connection after enforcing SSRF controls.
func (d *DirectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := d.dialerForNetwork(network)
	if d.resolver == nil {
		return dialer.DialContext(ctx, network, addr)
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return dialer.DialContext(ctx, network, addr)
	}
	if ip := net.ParseIP(host); ip != nil {
		return dialer.DialContext(ctx, network, addr)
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
		conn, dialErr := dialer.DialContext(ctx, network, target)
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

// domainPacketConn translates only the domain selected at dial time.
type domainPacketConn struct {
	net.PacketConn
	name   string
	target *net.UDPAddr
}

func (c *domainPacketConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if a != nil && a.String() == c.name {
		a = c.target
	}
	return c.PacketConn.WriteTo(b, a)
}
