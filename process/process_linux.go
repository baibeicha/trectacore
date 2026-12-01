//go:build linux

package process

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func lookupPIDByConn(localAddr, remoteAddr netip.AddrPort, network string) (uint32, bool) {
	isUDP := strings.HasPrefix(network, "udp")
	isV6 := localAddr.Addr().Is6()

	var procFile string
	switch {
	case isUDP && isV6:
		procFile = "/proc/net/udp6"
	case isUDP && !isV6:
		procFile = "/proc/net/udp"
	case !isUDP && isV6:
		procFile = "/proc/net/tcp6"
	default:
		procFile = "/proc/net/tcp"
	}

	inode, ok := findSocketInode(procFile, localAddr, remoteAddr, isUDP, isV6)
	if !ok || inode == "" {
		return 0, false
	}
	return findPIDByInode(inode)
}

func findSocketInode(procFile string, localAddr, remoteAddr netip.AddrPort, isUDP, isV6 bool) (string, bool) {
	f, err := os.Open(procFile)
	if err != nil {
		return "", false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Skip header line.
	if !scanner.Scan() {
		return "", false
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			continue
		}
		lAddr, lOk := parseProcAddrPort(fields[1], isV6)
		if !lOk || lAddr.Port() != localAddr.Port() {
			continue
		}
		if lAddr.Addr() != localAddr.Addr() && !(isUDP && lAddr.Addr().IsUnspecified()) {
			continue
		}
		if !isUDP && remoteAddr.IsValid() {
			rAddr, rOk := parseProcAddrPort(fields[2], isV6)
			if !rOk || rAddr != remoteAddr {
				continue
			}
		}
		return fields[9], true
	}
	return "", false
}

func parseProcAddrPort(s string, isV6 bool) (netip.AddrPort, bool) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return netip.AddrPort{}, false
	}
	if !isV6 && len(raw) == 4 {
		// /proc/net/tcp encodes IPv4 as host-endian 32-bit hex (little-endian on x86/arm64).
		var b [4]byte
		b[0], b[1], b[2], b[3] = raw[3], raw[2], raw[1], raw[0]
		return netip.AddrPortFrom(netip.AddrFrom4(b), uint16(port64)), true
	}
	if isV6 && len(raw) == 16 {
		var b [16]byte
		for i := 0; i < 16; i += 4 {
			b[i+0], b[i+1], b[i+2], b[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i+0]
		}
		return netip.AddrPortFrom(netip.AddrFrom16(b), uint16(port64)), true
	}
	return netip.AddrPort{}, false
}

func findPIDByInode(inode string) (uint32, bool) {
	target := "socket:[" + inode + "]"
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid64, err := strconv.ParseUint(entry.Name(), 10, 32)
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err == nil && link == target {
				return uint32(pid64), true
			}
		}
	}
	return 0, false
}

func lookupProcessPath(pid uint32) string {
	p, err := os.Readlink(filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10), "exe"))
	if err != nil {
		return ""
	}
	return p
}
