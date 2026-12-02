package tun

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const (
	managedResolvHeader = "# Managed by trecta TUN"
	backupKindSymlink   = "trecta-symlink:"
	backupKindFile      = "trecta-file:\n"
	backupKindMissing   = "trecta-missing:"
)

// parseLinuxDefaultGateway selects the lowest-metric IPv4 default route from
// `ip -4 route show default` output while ignoring tunName and trecta* devices.
func parseLinuxDefaultGateway(out, tunName string) (gw, dev string, ok bool) {
	bestMetric := int(^uint(0) >> 1)

	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		var curGW, curDev string
		curMetric := 0
		for i := 1; i < len(fields)-1; i++ {
			switch fields[i] {
			case "via":
				curGW = fields[i+1]
			case "dev":
				curDev = fields[i+1]
			case "metric":
				if m, err := strconv.Atoi(fields[i+1]); err == nil {
					curMetric = m
				}
			}
		}
		if curDev == "" && curGW == "" {
			continue
		}
		if curDev != "" && (curDev == tunName || strings.HasPrefix(curDev, "trecta")) {
			continue
		}
		if !ok || curMetric < bestMetric {
			bestMetric = curMetric
			gw = curGW
			dev = curDev
			ok = true
		}
	}
	return gw, dev, ok
}

func resolveTUNServerDNSIP(prefix netip.Prefix, rawDNS string) string {
	dnsAddr := strings.TrimSpace(rawDNS)
	if dnsAddr != "" {
		return dnsAddr
	}
	next := prefix.Addr().Next()
	if prefix.Contains(next) {
		return next.String()
	}
	prev := prefix.Addr().Prev()
	if prefix.Contains(prev) {
		return prev.String()
	}
	return prefix.Addr().String()
}

func shouldUseSystemdResolved(resolvectlHealthy bool, symlinkTarget, resolvConfContent string) bool {
	if !resolvectlHealthy {
		return false
	}
	if strings.Contains(symlinkTarget, "systemd") {
		return true
	}
	for _, line := range strings.Split(resolvConfContent, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && fields[0] == "nameserver" && fields[1] == "127.0.0.53" {
			return true
		}
	}
	return false
}

func isManagedResolvConf(content string) bool {
	return strings.HasPrefix(strings.TrimSpace(content), managedResolvHeader)
}

func formatManagedResolvConf(ifname, dnsIP string) string {
	return fmt.Sprintf("%s (%s)\nnameserver %s\n", managedResolvHeader, ifname, dnsIP)
}

func applyResolvConfOverride(resolvPath, backupPath, ifname, dnsIP string) error {
	var curContent string
	if raw, err := os.ReadFile(resolvPath); err == nil {
		curContent = string(raw)
	}

	// Only capture backup if one doesn't already exist and resolv.conf isn't
	// already managed by trecta (protects original DNS across crash restarts).
	if _, err := os.Stat(backupPath); os.IsNotExist(err) && !isManagedResolvConf(curContent) {
		var payload string
		info, lerr := os.Lstat(resolvPath)
		switch {
		case os.IsNotExist(lerr):
			payload = backupKindMissing
		case lerr != nil:
			return lerr
		case info.Mode()&os.ModeSymlink != 0:
			target, rerr := os.Readlink(resolvPath)
			if rerr != nil {
				return rerr
			}
			payload = backupKindSymlink + target
		default:
			raw, rerr := os.ReadFile(resolvPath)
			if rerr != nil {
				return rerr
			}
			payload = backupKindFile + string(raw)
		}
		if err := os.WriteFile(backupPath, []byte(payload), 0o600); err != nil {
			return err
		}
	}

	// Replace symlink (if any) cleanly with a regular file so target outside isn't mutated.
	if info, lerr := os.Lstat(resolvPath); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(resolvPath); err != nil {
			return err
		}
	}
	return os.WriteFile(resolvPath, []byte(formatManagedResolvConf(ifname, dnsIP)), 0o644)
}

func restoreResolvConfOverride(resolvPath, backupPath string) error {
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	data := string(raw)
	switch {
	case strings.HasPrefix(data, backupKindSymlink):
		target := strings.TrimPrefix(data, backupKindSymlink)
		_ = os.Remove(resolvPath)
		if err := os.Symlink(target, resolvPath); err != nil {
			return err
		}
	case strings.HasPrefix(data, backupKindFile):
		orig := strings.TrimPrefix(data, backupKindFile)
		_ = os.Remove(resolvPath)
		if err := os.WriteFile(resolvPath, []byte(orig), 0o644); err != nil {
			return err
		}
	case strings.HasPrefix(data, backupKindMissing):
		_ = os.Remove(resolvPath)
	default:
		return nil
	}
	return os.Remove(backupPath)
}
