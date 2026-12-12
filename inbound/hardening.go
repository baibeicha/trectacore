package inbound

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/baibeicha/trectacore/ssrf"
)

// HardeningOptions supplies deployment context for HardenSSRFPolicy.
type HardeningOptions struct {
	ControlAPIAddr string
	ProtectedPorts []uint16
	AllowSMTP      bool
}

var (
	hardenedSMTPPorts      = []uint16{25, 465, 587}
	hardenedAmplifierPorts = []uint16{19, 11211}
)

var hardenedDenyCIDRs = []string{
	// Loopback
	"127.0.0.0/8",
	"::1/128",
	// RFC 1918 private networks
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	// Cloud metadata & IPv4 link-local
	"169.254.169.254/32",
	"169.254.0.0/16",
	"fd00:ec2::254/128",
	"fd20:ce::254/128",
	// IPv6 link-local
	"fe80::/10",
	// CGNAT
	"100.64.0.0/10",
	// IPv6 Unique Local Addresses
	"fc00::/7",
}

// IsPublicListenerType reports whether typ is an internet-facing proxy/tunnel listener.
func IsPublicListenerType(typ string) bool {
	t := strings.ToLower(strings.TrimSpace(typ))
	switch t {
	case "vless-reality", "reality", "trojan", "ss2022", "https-proxy", "https":
		return true
	}
	return strings.HasPrefix(t, "2022-blake3-")
}

// IsPublicListenAddr reports whether listen binds to a wildcard or non-loopback address.
func IsPublicListenAddr(listen string) bool {
	trimmed := strings.TrimSpace(listen)
	if trimmed == "" {
		return true
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	} else {
		host = strings.TrimPrefix(strings.TrimSuffix(trimmed, "]"), "[")
	}
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" || host == "*" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return true
	}
	return !ip.IsLoopback()
}

// ControlAPIPortFromAddr extracts a non-zero TCP port from a host:port or :port address.
func ControlAPIPortFromAddr(addr string) (uint16, bool) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return 0, false
	}
	_, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return 0, false
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return 0, false
	}
	return uint16(p), true
}

// HardenSSRFPolicy enforces strict anti-SSRF defaults for public server deployments
// without introducing duplicate DenyCIDRs or DenyPorts entries.
func HardenSSRFPolicy(p ssrf.Policy, opts HardeningOptions) ssrf.Policy {
	out := ssrf.Policy{
		DenyPrivateNetworks: true,
		AllowCIDRs:          slices.Clone(p.AllowCIDRs),
	}

	seenCIDRs := make(map[string]struct{}, len(p.DenyCIDRs)+len(hardenedDenyCIDRs))
	for _, raw := range p.DenyCIDRs {
		cidr := strings.TrimSpace(raw)
		if cidr == "" {
			continue
		}
		if _, exists := seenCIDRs[cidr]; exists {
			continue
		}
		seenCIDRs[cidr] = struct{}{}
		out.DenyCIDRs = append(out.DenyCIDRs, cidr)
	}
	for _, cidr := range hardenedDenyCIDRs {
		if _, exists := seenCIDRs[cidr]; exists {
			continue
		}
		seenCIDRs[cidr] = struct{}{}
		out.DenyCIDRs = append(out.DenyCIDRs, cidr)
	}

	seenPorts := make(map[uint16]struct{}, len(p.DenyPorts)+len(opts.ProtectedPorts)+1)
	addPort := func(port uint16) {
		if port == 0 {
			return
		}
		if _, exists := seenPorts[port]; exists {
			return
		}
		seenPorts[port] = struct{}{}
		out.DenyPorts = append(out.DenyPorts, port)
	}

	for _, port := range p.DenyPorts {
		addPort(port)
	}
	if apiPort, ok := ControlAPIPortFromAddr(opts.ControlAPIAddr); ok {
		addPort(apiPort)
	}
	for _, port := range opts.ProtectedPorts {
		addPort(port)
	}
	if !opts.AllowSMTP {
		for _, port := range hardenedSMTPPorts {
			addPort(port)
		}
	}
	for _, port := range hardenedAmplifierPorts {
		addPort(port)
	}

	return out
}
