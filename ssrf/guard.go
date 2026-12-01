// Package ssrf enforces post-DNS IP address policies to prevent Server-Side
// Request Forgery (SSRF) and DNS-rebinding attacks against local or private networks.
package ssrf

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
)

// ErrBlocked is returned when a target socket IP violates the active SSRF policy.
var ErrBlocked = errors.New("ssrf: target address blocked by policy")

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	reservedV4     = netip.MustParsePrefix("240.0.0.0/4")
	v6UniqueLocal  = netip.MustParsePrefix("fc00::/7")
	v4ThisNetwork  = netip.MustParsePrefix("0.0.0.0/8")
)

// Policy defines which destination IP ranges are allowed or blocked.
type Policy struct {
	DenyPrivateNetworks bool
	AllowCIDRs          []string
	DenyCIDRs           []string
}

// Guard validates resolved IP addresses before and during socket connection setup.
type Guard struct {
	denyPrivate bool
	allow       []netip.Prefix
	deny        []netip.Prefix
}

// NewGuard compiles a Policy into an immutable SSRF Guard.
func NewGuard(p Policy) (*Guard, error) {
	allow, err := parsePrefixes(p.AllowCIDRs)
	if err != nil {
		return nil, fmt.Errorf("ssrf: allow_cidrs: %w", err)
	}
	deny, err := parsePrefixes(p.DenyCIDRs)
	if err != nil {
		return nil, fmt.Errorf("ssrf: deny_cidrs: %w", err)
	}
	return &Guard{
		denyPrivate: p.DenyPrivateNetworks,
		allow:       allow,
		deny:        deny,
	}, nil
}

// CheckAddr validates addr against explicit deny/allow prefixes and private network rules.
func (g *Guard) CheckAddr(addr netip.Addr) error {
	if g == nil {
		return nil
	}
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrBlocked)
	}
	// Unmap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) so IPv4 checks always apply.
	addr = addr.Unmap()

	for _, p := range g.deny {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s matches deny CIDR %s", ErrBlocked, addr, p)
		}
	}
	for _, p := range g.allow {
		if p.Contains(addr) {
			return nil
		}
	}
	if g.denyPrivate && isNonPublicAddr(addr) {
		return fmt.Errorf("%w: non-public destination %s", ErrBlocked, addr)
	}
	return nil
}

// DialerControl returns a net.Dialer.Control hook that inspects the resolved
// destination socket address immediately prior to connect(2), stopping DNS rebinding.
func (g *Guard) DialerControl() func(network, address string, c syscall.RawConn) error {
	if g == nil {
		return nil
	}
	return func(_ string, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("%w: cannot parse socket address %q: %v", ErrBlocked, address, err)
		}
		return g.CheckAddr(ap.Addr())
	}
}

func isNonPublicAddr(addr netip.Addr) bool {
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		return cgnatPrefix.Contains(addr) ||
			reservedV4.Contains(addr) ||
			v4ThisNetwork.Contains(addr)
	}
	return v6UniqueLocal.Contains(addr)
}

func parsePrefixes(raw []string) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
