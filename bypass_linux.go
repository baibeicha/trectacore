//go:build linux

package trectacore

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
)

var linuxIfNameCache sync.Map // map[uint32]string

// DetectPhysicalIfIndex returns the Linux interface index owning the active
// lowest-metric IPv4 default route (excluding loopback and TUN interfaces).
func DetectPhysicalIfIndex() uint32 {
	var ifName string
	if raw, err := os.ReadFile("/proc/net/route"); err == nil {
		if name, ok := parseProcNetRouteDefault(string(raw), isLinuxTUNOrLoopbackName); ok {
			ifName = name
		}
	}
	if ifName == "" {
		if out, err := exec.Command("ip", "-4", "route", "show", "default").CombinedOutput(); err == nil {
			_, dev, ok := parseIPRouteDefault(string(out), isLinuxTUNOrLoopbackName)
			if ok {
				ifName = dev
			}
		}
	}
	if ifName == "" {
		return 0
	}
	iface, err := net.InterfaceByName(ifName)
	if err != nil || !isUsablePhysicalLinuxIface(iface) {
		return 0
	}
	idx := uint32(iface.Index)
	if idx != 0 {
		linuxIfNameCache.Store(idx, iface.Name)
	}
	return idx
}

func isLinuxTUNOrLoopbackName(name string) bool {
	if name == "" || name == "lo" {
		return true
	}
	if strings.HasPrefix(name, "trecta") {
		return true
	}
	return false
}

func isUsablePhysicalLinuxIface(iface *net.Interface) bool {
	if iface == nil || iface.Index <= 0 {
		return false
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return false
	}
	addrs, err := iface.Addrs()
	if err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ipNet.IP); ok && linuxFakeIPPrefix.Contains(addr.Unmap()) {
					return false
				}
			}
		}
	}
	return true
}

func resolveLinuxIfName(ifIndex uint32) string {
	if ifIndex == 0 {
		return ""
	}
	if cached, ok := linuxIfNameCache.Load(ifIndex); ok {
		if name, ok := cached.(string); ok && name != "" {
			return name
		}
	}
	iface, err := net.InterfaceByIndex(int(ifIndex))
	if err != nil || iface == nil || iface.Name == "" {
		return ""
	}
	linuxIfNameCache.Store(ifIndex, iface.Name)
	return iface.Name
}

func applyUnicastIfControl(_ string, fd uintptr, ifIndex uint32) error {
	if ifIndex == 0 {
		return nil
	}
	ifName := resolveLinuxIfName(ifIndex)
	if ifName == "" {
		return nil
	}
	_ = syscall.BindToDevice(int(fd), ifName)
	return nil
}
