//go:build windows

package trectacore

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

const (
	winIPUnicastIf   = 31 // IP_UNICAST_IF in ws2ipdef.h
	winIPv6UnicastIf = 31 // IPV6_UNICAST_IF in ws2ipdef.h
)

// DetectPhysicalIfIndex returns the Windows interface index owning the active
// lowest-metric IPv4 default route (excluding TUN prefixes like 198.18.0.0/15).
func DetectPhysicalIfIndex() uint32 {
	out, err := exec.Command("route", "print", "-4", "0.0.0.0").CombinedOutput()
	if err != nil {
		return 0
	}
	bestMetric := int(^uint(0) >> 1)
	var bestIfIP netip.Addr
	fakeNet := netip.MustParsePrefix("198.18.0.0/15")
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		ifIP, err := netip.ParseAddr(fields[3])
		if err != nil || !ifIP.Is4() || fakeNet.Contains(ifIP) {
			continue
		}
		m, err := strconv.Atoi(fields[4])
		if err != nil {
			m = bestMetric - 1
		}
		if !bestIfIP.IsValid() || m < bestMetric {
			bestMetric = m
			bestIfIP = ifIP
		}
	}
	if !bestIfIP.IsValid() {
		return 0
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ipNet.IP); ok && addr.Unmap() == bestIfIP {
				return uint32(iface.Index)
			}
		}
	}
	return 0
}

func applyUnicastIfControl(network string, fd uintptr, ifIndex uint32) error {
	if ifIndex == 0 {
		return nil
	}
	handle := syscall.Handle(fd)
	if strings.HasSuffix(network, "6") {
		_ = syscall.SetsockoptInt(handle, syscall.IPPROTO_IPV6, winIPv6UnicastIf, int(ifIndex))
		return nil
	}
	// Windows IP_UNICAST_IF takes a 32-bit interface index in network byte order
	// inside the DWORD pointed to by SetsockoptInt.
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], ifIndex)
	val := int(int32(binary.LittleEndian.Uint32(buf[:])))
	_ = syscall.SetsockoptInt(handle, syscall.IPPROTO_IP, winIPUnicastIf, val)
	return nil
}
