//go:build windows

package tun

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const winCreateNoWindow uint32 = 0x08000000

func hiddenCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: winCreateNoWindow,
	}
	return cmd
}

func configureDevice(ifname string, cfg Config) error {
	prefix, err := netip.ParsePrefix(cfg.Addr)
	if err != nil {
		return fmt.Errorf("tun: parse Addr %q: %w", cfg.Addr, err)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("tun: windows configureDevice currently requires IPv4 Addr, got %q", cfg.Addr)
	}

	dnsAddr := strings.TrimSpace(cfg.DNS)
	if dnsAddr == "" {
		next := prefix.Addr().Next()
		if prefix.Contains(next) {
			dnsAddr = next.String()
		} else {
			dnsAddr = prefix.Addr().String()
		}
	}

	// Resolve physical default gateway BEFORE adding split-default TUN routes.
	gw, gwErr := defaultWindowsGateway()
	if len(cfg.ExcludeCIDRs) > 0 && gwErr != nil {
		return fmt.Errorf("tun: resolve default gateway for ExcludeCIDRs: %w", gwErr)
	}

	mask := prefixMaskString(prefix)
	if err := runCmd("netsh", "interface", "ipv4", "set", "address",
		"name="+ifname, "source=static", "address="+prefix.Addr().String(), "mask="+mask, "gateway=none", "store=active"); err != nil {
		return fmt.Errorf("tun: set interface address: %w", err)
	}

	// Lower interface metric so Windows selects trecta0's DNS and split-default routes over Wi-Fi/Ethernet.
	if err := runCmd("netsh", "interface", "ipv4", "set", "interface",
		"interface="+ifname, "metric=1", "store=active"); err != nil {
		return fmt.Errorf("tun: set interface metric: %w", err)
	}

	if err := runCmd("netsh", "interface", "ipv4", "set", "subinterface",
		"interface="+ifname, fmt.Sprintf("mtu=%d", cfg.MTU), "store=active"); err != nil {
		return fmt.Errorf("tun: set interface mtu: %w", err)
	}

	if err := runCmd("netsh", "interface", "ipv4", "set", "dnsservers",
		"name="+ifname, "source=static", "address="+dnsAddr, "register=none", "validate=no"); err != nil {
		return fmt.Errorf("tun: set interface dns: %w", err)
	}

	// Add explicit bypass routes through the physical gateway BEFORE hijacking 0.0.0.0/1 + 128.0.0.0/1.
	if gwErr == nil {
		for _, cidr := range cfg.ExcludeCIDRs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				cleanupDevice(ifname, cfg)
				return fmt.Errorf("tun: parse ExcludeCIDR %q: %w", cidr, err)
			}
			p = p.Masked()
			if !p.Addr().Is4() {
				continue
			}
			_ = runCmd("route", "add", p.Addr().String(), "mask", prefixMaskString(p), gw, "metric", "5")
		}
	}

	for _, splitPrefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := addWindowsTUNRoute(splitPrefix, ifname, dnsAddr); err != nil {
			cleanupDevice(ifname, cfg)
			return fmt.Errorf("tun: add route %s: %w", splitPrefix, err)
		}
	}

	_ = runCmd("ipconfig", "/flushdns")
	return nil
}

func addWindowsTUNRoute(prefix, ifname, dnsAddr string) error {
	err := runCmd("netsh", "interface", "ipv4", "add", "route",
		"prefix="+prefix, "interface="+ifname, "metric=1", "store=active")
	if err != nil && dnsAddr != "" {
		return runCmd("netsh", "interface", "ipv4", "add", "route",
			"prefix="+prefix, "interface="+ifname, "nexthop="+dnsAddr, "metric=1", "store=active")
	}
	return err
}

func cleanupDevice(ifname string, cfg Config) {
	if ifname != "" {
		for _, splitPrefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			_ = runCmd("netsh", "interface", "ipv4", "delete", "route",
				"prefix="+splitPrefix, "interface="+ifname, "store=active")
			if cfg.DNS != "" {
				_ = runCmd("netsh", "interface", "ipv4", "delete", "route",
					"prefix="+splitPrefix, "interface="+ifname, "nexthop="+cfg.DNS, "store=active")
			}
		}
	}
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
	_ = runCmd("ipconfig", "/flushdns")
}

func defaultWindowsGateway() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := hiddenCommand(ctx, "route", "print", "-4", "0.0.0.0").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	bestMetric := int(^uint(0) >> 1)
	var bestGW string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			addr, err := netip.ParseAddr(fields[2])
			if err != nil || !addr.Is4() {
				continue
			}
			m, err := strconv.Atoi(fields[4])
			if err != nil {
				m = bestMetric - 1
			}
			if bestGW == "" || m < bestMetric {
				bestMetric = m
				bestGW = addr.String()
			}
		}
	}
	if bestGW == "" {
		return "", fmt.Errorf("no default IPv4 gateway found")
	}
	return bestGW, nil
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := hiddenCommand(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}
