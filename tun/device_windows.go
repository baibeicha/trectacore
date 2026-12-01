//go:build windows

package tun

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

func configureDevice(ifname string, cfg Config) error {
	prefix, err := netip.ParsePrefix(cfg.Addr)
	if err != nil {
		return fmt.Errorf("tun: parse Addr %q: %w", cfg.Addr, err)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("tun: windows configureDevice currently requires IPv4 Addr, got %q", cfg.Addr)
	}

	mask := prefixMaskString(prefix)
	if err := runCmd("netsh", "interface", "ipv4", "set", "address",
		"name="+ifname, "source=static", "address="+prefix.Addr().String(), "mask="+mask); err != nil {
		return fmt.Errorf("tun: set interface address: %w", err)
	}

	dnsAddr := cfg.DNS
	if dnsAddr == "" {
		dnsAddr = prefix.Addr().String()
	}
	if err := runCmd("netsh", "interface", "ipv4", "set", "dnsservers",
		"name="+ifname, "source=static", "address="+dnsAddr, "validate=no"); err != nil {
		return fmt.Errorf("tun: set interface dns: %w", err)
	}

	// Route the Fake-IP range (and default traffic if configured) through the TUN interface.
	if err := runCmd("netsh", "interface", "ipv4", "set", "subinterface",
		ifname, fmt.Sprintf("mtu=%d", cfg.MTU), "store=active"); err != nil {
		return fmt.Errorf("tun: set interface mtu: %w", err)
	}

	if len(cfg.ExcludeCIDRs) > 0 {
		gw, gwErr := defaultWindowsGateway()
		if gwErr != nil {
			return fmt.Errorf("tun: resolve default gateway for ExcludeCIDRs: %w", gwErr)
		}
		for _, cidr := range cfg.ExcludeCIDRs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				return fmt.Errorf("tun: parse ExcludeCIDR %q: %w", cidr, err)
			}
			p = p.Masked()
			if !p.Addr().Is4() {
				continue
			}
			_ = runCmd("route", "add", p.Addr().String(), "mask", prefixMaskString(p), gw, "metric", "5")
		}
	}

	return nil
}

func cleanupDevice(ifname string, cfg Config) {
	for _, cidr := range cfg.ExcludeCIDRs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4() {
			_ = runCmd("route", "delete", p.Addr().String(), "mask", prefixMaskString(p))
		}
	}
	_ = ifname
}

func defaultWindowsGateway() (string, error) {
	out, err := exec.Command("route", "print", "0.0.0.0").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			if addr, err := netip.ParseAddr(fields[2]); err == nil && addr.Is4() {
				return addr.String(), nil
			}
		}
	}
	return "", fmt.Errorf("no default IPv4 gateway found")
}

func prefixMaskString(p netip.Prefix) string {
	bits := p.Bits()
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}
