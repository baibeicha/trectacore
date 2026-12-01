//go:build linux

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

	if err := runCmd("ip", "addr", "replace", prefix.String(), "dev", ifname); err != nil {
		return fmt.Errorf("tun: assign address: %w", err)
	}
	if err := runCmd("ip", "link", "set", "dev", ifname, "mtu", fmt.Sprintf("%d", cfg.MTU), "up"); err != nil {
		return fmt.Errorf("tun: bring link up: %w", err)
	}

	if len(cfg.ExcludeCIDRs) > 0 {
		gw, dev, gwErr := defaultLinuxGateway()
		if gwErr != nil {
			return fmt.Errorf("tun: resolve default gateway for ExcludeCIDRs: %w", gwErr)
		}
		for _, cidr := range cfg.ExcludeCIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("tun: parse ExcludeCIDR %q: %w", cidr, err)
			}
			args := []string{"route", "replace", cidr}
			if gw != "" {
				args = append(args, "via", gw)
			}
			if dev != "" {
				args = append(args, "dev", dev)
			}
			if err := runCmd("ip", args...); err != nil {
				return fmt.Errorf("tun: add exclude route %s: %w", cidr, err)
			}
		}
	}

	return nil
}

func cleanupDevice(ifname string, cfg Config) {
	for _, cidr := range cfg.ExcludeCIDRs {
		_ = runCmd("ip", "route", "del", cidr)
	}
	_ = runCmd("ip", "link", "set", "dev", ifname, "down")
}

func defaultLinuxGateway() (gw, dev string, err error) {
	out, err := exec.Command("ip", "route", "show", "default").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		switch fields[i] {
		case "via":
			gw = fields[i+1]
		case "dev":
			dev = fields[i+1]
		}
	}
	if gw == "" && dev == "" {
		return "", "", fmt.Errorf("no default route found")
	}
	return gw, dev, nil
}

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}
