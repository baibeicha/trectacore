//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net"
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

	iface, err := net.InterfaceByName(ifname)
	if err != nil || iface == nil || iface.Index <= 0 {
		return fmt.Errorf("tun: lookup interface %q: %w", ifname, err)
	}

	dnsAddr := resolveTUNServerDNSIP(prefix, cfg.DNS)

	// Resolve physical default gateway BEFORE adding split-default TUN routes.
	gw, dev, gwErr := defaultLinuxGateway(ifname)
	if len(cfg.ExcludeCIDRs) > 0 && gwErr != nil {
		return fmt.Errorf("tun: resolve default gateway for ExcludeCIDRs: %w", gwErr)
	}

	if err := nlReplaceIPv4Addr(iface.Index, prefix); err != nil {
		return fmt.Errorf("tun: assign address via netlink: %w", err)
	}
	if err := nlSetLinkMTUAndState(iface.Index, cfg.MTU, true); err != nil {
		return fmt.Errorf("tun: bring link up via netlink: %w", err)
	}

	// Best-effort disable strict reverse-path filtering on the TUN interface so
	// Fake-IP packets bypass asymmetric route drops cleanly.
	_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv4/conf", ifname, "rp_filter"), []byte("0\n"), 0o644)

	if gwErr == nil {
		var gwAddr netip.Addr
		if gw != "" {
			gwAddr, _ = netip.ParseAddr(gw)
		}
		devIdx := 0
		if dev != "" {
			if di, err := net.InterfaceByName(dev); err == nil && di != nil {
				devIdx = di.Index
			}
		}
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
			if err := nlRouteIPv4(true, p, gwAddr, devIdx, 5); err != nil {
				cleanupDevice(ifname, cfg)
				return fmt.Errorf("tun: add exclude route %s via netlink: %w", cidr, err)
			}
		}
	}

	for _, splitPrefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		sp := netip.MustParsePrefix(splitPrefix)
		if err := nlRouteIPv4(true, sp, netip.Addr{}, iface.Index, 1); err != nil {
			cleanupDevice(ifname, cfg)
			return fmt.Errorf("tun: add route %s via netlink: %w", splitPrefix, err)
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
	var ifIdx int
	if ifname != "" {
		if iface, err := net.InterfaceByName(ifname); err == nil && iface != nil {
			ifIdx = iface.Index
		}
		for _, splitPrefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			_ = nlRouteIPv4(false, netip.MustParsePrefix(splitPrefix), netip.Addr{}, ifIdx, 0)
		}
	}
	for _, cidr := range cfg.ExcludeCIDRs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		p = p.Masked()
		if p.Addr().Is4() {
			_ = nlRouteIPv4(false, p, netip.Addr{}, 0, 5)
		}
	}
	if ifIdx > 0 {
		_ = nlSetLinkMTUAndState(ifIdx, 0, false)
	}
}

func defaultLinuxGateway(tunName string) (gw, dev string, err error) {
	skipFn := func(name string) bool {
		if name == tunName {
			return true
		}
		return isTrectaTUNOrLoopback(name)
	}
	if raw, rerr := os.ReadFile("/proc/net/route"); rerr == nil {
		if gwAddr, ifDev, ok := parseProcNetRouteDefaultGateway(string(raw), skipFn); ok {
			gwStr := ""
			if gwAddr.IsValid() {
				gwStr = gwAddr.String()
			}
			return gwStr, ifDev, nil
		}
	}
	if gwAddr, ifDev, ok, nlErr := nlDefaultIPv4Gateway(tunName); nlErr == nil && ok {
		gwStr := ""
		if gwAddr.IsValid() {
			gwStr = gwAddr.String()
		}
		return gwStr, ifDev, nil
	}
	if _, lookErr := exec.LookPath("ip"); lookErr == nil {
		out, cmdErr := exec.Command("ip", "-4", "route", "show", "default").CombinedOutput()
		if cmdErr == nil {
			if gwStr, ifDev, ok := parseLinuxDefaultGateway(string(out), tunName); ok {
				return gwStr, ifDev, nil
			}
		}
	}
	return "", "", errors.New("no default IPv4 route found")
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
			return decorateLinuxPermissionHint(err)
		}
		if err := runCmd("resolvectl", "domain", ifname, "~."); err != nil {
			return decorateLinuxPermissionHint(err)
		}
		_ = runCmd("resolvectl", "default-route", ifname, "true")
		_ = runCmd("resolvectl", "flush-caches")
		return nil
	}

	if err := applyResolvConfOverride(systemResolvConfPath, linuxResolvBackupPath(ifname), ifname, dnsAddr); err != nil {
		return decorateLinuxPermissionHint(err)
	}
	if _, err := exec.LookPath("resolvectl"); err == nil {
		_ = runCmd("resolvectl", "flush-caches")
	}
	return nil
}

func decorateLinuxPermissionHint(err error) error {
	if err == nil || os.Geteuid() == 0 {
		return err
	}
	return fmt.Errorf("%w (run `trecta tun install` once for rootless/sudo TUN setup)", err)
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
