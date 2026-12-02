//go:build linux

package tun

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const systemResolvConfPath = "/etc/resolv.conf"

func configureDevice(ifname string, cfg Config) error {
	prefix, err := netip.ParsePrefix(cfg.Addr)
	if err != nil {
		return fmt.Errorf("tun: parse Addr %q: %w", cfg.Addr, err)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("tun: linux configureDevice requires IPv4 Addr, got %q", cfg.Addr)
	}

	dnsAddr := resolveTUNServerDNSIP(prefix, cfg.DNS)

	// Resolve physical default gateway BEFORE adding split-default TUN routes.
	gw, dev, gwErr := defaultLinuxGateway(ifname)
	if len(cfg.ExcludeCIDRs) > 0 && gwErr != nil {
		return fmt.Errorf("tun: resolve default gateway for ExcludeCIDRs: %w", gwErr)
	}

	if err := runCmd("ip", "addr", "replace", prefix.String(), "dev", ifname); err != nil {
		return fmt.Errorf("tun: assign address: %w", err)
	}
	if err := runCmd("ip", "link", "set", "dev", ifname, "mtu", fmt.Sprintf("%d", cfg.MTU), "up"); err != nil {
		return fmt.Errorf("tun: bring link up: %w", err)
	}

	// Best-effort disable strict reverse-path filtering on the TUN interface so
	// Fake-IP packets bypass asymmetric route drops cleanly.
	_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv4/conf", ifname, "rp_filter"), []byte("0\n"), 0o644)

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
			args := []string{"route", "replace", p.String()}
			if gw != "" {
				args = append(args, "via", gw)
			}
			if dev != "" {
				args = append(args, "dev", dev)
			}
			args = append(args, "metric", "5")
			if err := runCmd("ip", args...); err != nil {
				cleanupDevice(ifname, cfg)
				return fmt.Errorf("tun: add exclude route %s: %w", cidr, err)
			}
		}
	}

	for _, splitPrefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := runCmd("ip", "route", "replace", splitPrefix, "dev", ifname, "metric", "1"); err != nil {
			cleanupDevice(ifname, cfg)
			return fmt.Errorf("tun: add route %s: %w", splitPrefix, err)
		}
	}

	if err := configureLinuxDNS(ifname, dnsAddr); err != nil {
		cleanupDevice(ifname, cfg)
		return fmt.Errorf("tun: configure linux dns: %w", err)
	}

	return nil
}

func cleanupDevice(ifname string, cfg Config) {
	cleanupLinuxDNS(ifname)
	if ifname != "" {
		for _, splitPrefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			_ = runCmd("ip", "route", "del", splitPrefix, "dev", ifname)
		}
	}
	for _, cidr := range cfg.ExcludeCIDRs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4() {
			_ = runCmd("ip", "route", "del", p.String())
		}
	}
	if ifname != "" {
		_ = runCmd("ip", "link", "set", "dev", ifname, "down")
	}
}

func defaultLinuxGateway(tunName string) (gw, dev string, err error) {
	out, err := exec.Command("ip", "-4", "route", "show", "default").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	gw, dev, ok := parseLinuxDefaultGateway(string(out), tunName)
	if !ok {
		return "", "", fmt.Errorf("no default IPv4 route found")
	}
	return gw, dev, nil
}

func linuxResolvBackupPath(ifname string) string {
	name := fmt.Sprintf("trecta-tun-%s-resolv.bak", ifname)
	if st, err := os.Stat("/run"); err == nil && st.IsDir() {
		return filepath.Join("/run", name)
	}
	return filepath.Join(os.TempDir(), name)
}

func isSystemdResolvedActive() (healthy bool, symlinkTarget string, resolvContent string) {
	if _, err := exec.LookPath("resolvectl"); err == nil {
		if err := exec.Command("resolvectl", "status").Run(); err == nil {
			healthy = true
		}
	}
	if target, err := os.Readlink(systemResolvConfPath); err == nil {
		symlinkTarget = target
	}
	if raw, err := os.ReadFile(systemResolvConfPath); err == nil {
		resolvContent = string(raw)
	}
	return healthy, symlinkTarget, resolvContent
}

func configureLinuxDNS(ifname, dnsAddr string) error {
	if dnsAddr == "" {
		return nil
	}
	healthy, symlinkTarget, content := isSystemdResolvedActive()
	if shouldUseSystemdResolved(healthy, symlinkTarget, content) {
		if err := runCmd("resolvectl", "dns", ifname, dnsAddr); err != nil {
			return err
		}
		if err := runCmd("resolvectl", "domain", ifname, "~."); err != nil {
			return err
		}
		_ = runCmd("resolvectl", "default-route", ifname, "true")
		_ = runCmd("resolvectl", "flush-caches")
		return nil
	}

	if err := applyResolvConfOverride(systemResolvConfPath, linuxResolvBackupPath(ifname), ifname, dnsAddr); err != nil {
		return err
	}
	if _, err := exec.LookPath("resolvectl"); err == nil {
		_ = runCmd("resolvectl", "flush-caches")
	}
	return nil
}

func cleanupLinuxDNS(ifname string) {
	if ifname == "" {
		return
	}
	if _, err := exec.LookPath("resolvectl"); err == nil {
		_ = runCmd("resolvectl", "revert", ifname)
		_ = runCmd("resolvectl", "flush-caches")
	}
	_ = restoreResolvConfOverride(systemResolvConfPath, linuxResolvBackupPath(ifname))
}

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}
