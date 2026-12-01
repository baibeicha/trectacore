//go:build !windows && !linux

package process

import "net/netip"

func lookupPIDByConn(localAddr, remoteAddr netip.AddrPort, network string) (uint32, bool) {
	return 0, false
}

func lookupProcessPath(pid uint32) string {
	return ""
}
