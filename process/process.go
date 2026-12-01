// Package process resolves local socket endpoints to owning OS process
// metadata (PID, executable name, and full path) without CGO.
package process

import (
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultPIDCacheTTL = 5 * time.Second

// Info describes the OS process owning a network socket.
type Info struct {
	PID  uint32
	Name string
	Path string
}

type cachedProcEntry struct {
	info      Info
	expiresAt time.Time
}

var (
	pidCacheMu sync.RWMutex
	pidCache   = make(map[uint32]cachedProcEntry)
)

// LookupByConn resolves the local process owning the socket identified by
// localAddr, remoteAddr, and network ("tcp", "tcp4", "tcp6", "udp", "udp4", "udp6").
func LookupByConn(localAddr, remoteAddr netip.AddrPort, network string) (Info, bool) {
	if !localAddr.IsValid() {
		return Info{}, false
	}
	netNorm := strings.ToLower(strings.TrimSpace(network))
	if netNorm == "" {
		netNorm = "tcp"
	}

	// Unmap IPv4-mapped IPv6 addresses for consistent matching.
	if localAddr.Addr().Is4In6() {
		localAddr = netip.AddrPortFrom(localAddr.Addr().Unmap(), localAddr.Port())
	}
	if remoteAddr.IsValid() && remoteAddr.Addr().Is4In6() {
		remoteAddr = netip.AddrPortFrom(remoteAddr.Addr().Unmap(), remoteAddr.Port())
	}

	pid, ok := lookupPIDByConn(localAddr, remoteAddr, netNorm)
	if !ok || pid == 0 {
		return Info{}, false
	}

	now := time.Now()
	pidCacheMu.RLock()
	if entry, hit := pidCache[pid]; hit && now.Before(entry.expiresAt) {
		pidCacheMu.RUnlock()
		return entry.info, true
	}
	pidCacheMu.RUnlock()

	exePath := lookupProcessPath(pid)
	name := ""
	if exePath != "" {
		name = filepath.Base(exePath)
	}
	info := Info{
		PID:  pid,
		Name: name,
		Path: exePath,
	}

	pidCacheMu.Lock()
	// Bound cache growth opportunistically.
	if len(pidCache) > 2048 {
		for k, v := range pidCache {
			if !now.Before(v.expiresAt) {
				delete(pidCache, k)
			}
		}
	}
	pidCache[pid] = cachedProcEntry{
		info:      info,
		expiresAt: now.Add(defaultPIDCacheTTL),
	}
	pidCacheMu.Unlock()

	return info, true
}
