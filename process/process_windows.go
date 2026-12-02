//go:build windows

package process

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	afINET  = 2
	afINET6 = 23

	tcpTableOwnerPIDAll = 5
	udpTableOwnerPIDAll = 1

	processQueryLimitedInformation = 0x1000
	errInsufficientBuffer          = 122

	initialTableBufSize   = 32 * 1024
	maxPooledTableBufSize = 512 * 1024
)

type tableBuffer struct {
	data []byte
}

var extTablePool = sync.Pool{
	New: func() any {
		return &tableBuffer{data: make([]byte, initialTableBufSize)}
	},
}

var (
	modIPHlpAPI                  = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable      = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable      = modIPHlpAPI.NewProc("GetExtendedUdpTable")
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
	procQueryFullProcessImageW   = modKernel32.NewProc("QueryFullProcessImageNameW")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeId  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeId uint32
	RemotePort    uint32
	State         uint32
	OwningPid     uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeId uint32
	LocalPort    uint32
	OwningPid    uint32
}

func lookupPIDByConn(localAddr, remoteAddr netip.AddrPort, network string) (uint32, bool) {
	isUDP := strings.HasPrefix(network, "udp")
	isV6 := localAddr.Addr().Is6()

	if isUDP {
		if isV6 {
			return lookupUDP6(localAddr)
		}
		return lookupUDP4(localAddr)
	}
	if isV6 {
		return lookupTCP6(localAddr, remoteAddr)
	}
	return lookupTCP4(localAddr, remoteAddr)
}

func withExtendedTable(proc *syscall.LazyProc, af, tableClass uint32, scan func(buf []byte) (uint32, bool)) (uint32, bool) {
	tb := extTablePool.Get().(*tableBuffer)
	defer func() {
		if cap(tb.data) <= maxPooledTableBufSize {
			extTablePool.Put(tb)
		}
	}()

	if len(tb.data) < initialTableBufSize {
		tb.data = make([]byte, initialTableBufSize)
	}
	size := uint32(cap(tb.data))
	tb.data = tb.data[:cap(tb.data)]

	// Optimistically read into the pooled buffer in a single syscall; only retry
	// when the OS table outgrew the buffer.
	ret, _, _ := proc.Call(
		uintptr(unsafe.Pointer(&tb.data[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(af),
		uintptr(tableClass),
		0,
	)
	if ret == errInsufficientBuffer {
		if size < 4 {
			return 0, false
		}
		// Add small headroom so tables growing slightly between calls don't miss twice.
		allocSize := size + 4096
		if allocSize < size {
			allocSize = size
		}
		tb.data = make([]byte, allocSize)
		size = allocSize
		ret, _, _ = proc.Call(
			uintptr(unsafe.Pointer(&tb.data[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			uintptr(tableClass),
			0,
		)
	}
	if ret != 0 || size < 4 {
		return 0, false
	}
	validLen := int(size)
	if validLen > len(tb.data) {
		validLen = len(tb.data)
	}
	return scan(tb.data[:validLen])
}

func lookupTCP4(localAddr, remoteAddr netip.AddrPort) (uint32, bool) {
	return withExtendedTable(procGetExtendedTcpTable, afINET, tcpTableOwnerPIDAll, func(buf []byte) (uint32, bool) {
		numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
		rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
		if uint64(len(buf)) < 4+uint64(numEntries)*uint64(rowSize) {
			return 0, false
		}

		rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)
		for i := range rows {
			row := &rows[i]
			lAddr := ipv4FromUint32(row.LocalAddr)
			lPort := ntohsUint32(row.LocalPort)
			if lAddr != localAddr.Addr() || lPort != localAddr.Port() {
				continue
			}
			if remoteAddr.IsValid() {
				rAddr := ipv4FromUint32(row.RemoteAddr)
				rPort := ntohsUint32(row.RemotePort)
				if rAddr != remoteAddr.Addr() || rPort != remoteAddr.Port() {
					continue
				}
			}
			return row.OwningPid, true
		}
		return 0, false
	})
}

func lookupTCP6(localAddr, remoteAddr netip.AddrPort) (uint32, bool) {
	return withExtendedTable(procGetExtendedTcpTable, afINET6, tcpTableOwnerPIDAll, func(buf []byte) (uint32, bool) {
		numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
		rowSize := unsafe.Sizeof(mibTCP6RowOwnerPID{})
		if uint64(len(buf)) < 4+uint64(numEntries)*uint64(rowSize) {
			return 0, false
		}

		rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)
		for i := range rows {
			row := &rows[i]
			lAddr := netip.AddrFrom16(row.LocalAddr)
			lPort := ntohsUint32(row.LocalPort)
			if lAddr != localAddr.Addr() || lPort != localAddr.Port() {
				continue
			}
			if remoteAddr.IsValid() {
				rAddr := netip.AddrFrom16(row.RemoteAddr)
				rPort := ntohsUint32(row.RemotePort)
				if rAddr != remoteAddr.Addr() || rPort != remoteAddr.Port() {
					continue
				}
			}
			return row.OwningPid, true
		}
		return 0, false
	})
}

func lookupUDP4(localAddr netip.AddrPort) (uint32, bool) {
	return withExtendedTable(procGetExtendedUdpTable, afINET, udpTableOwnerPIDAll, func(buf []byte) (uint32, bool) {
		numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
		rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
		if uint64(len(buf)) < 4+uint64(numEntries)*uint64(rowSize) {
			return 0, false
		}

		rows := unsafe.Slice((*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)
		for i := range rows {
			row := &rows[i]
			lAddr := ipv4FromUint32(row.LocalAddr)
			lPort := ntohsUint32(row.LocalPort)
			if lPort == localAddr.Port() && (lAddr == localAddr.Addr() || lAddr.IsUnspecified()) {
				return row.OwningPid, true
			}
		}
		return 0, false
	})
}

func lookupUDP6(localAddr netip.AddrPort) (uint32, bool) {
	return withExtendedTable(procGetExtendedUdpTable, afINET6, udpTableOwnerPIDAll, func(buf []byte) (uint32, bool) {
		numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
		rowSize := unsafe.Sizeof(mibUDP6RowOwnerPID{})
		if uint64(len(buf)) < 4+uint64(numEntries)*uint64(rowSize) {
			return 0, false
		}

		rows := unsafe.Slice((*mibUDP6RowOwnerPID)(unsafe.Pointer(&buf[4])), numEntries)
		for i := range rows {
			row := &rows[i]
			lAddr := netip.AddrFrom16(row.LocalAddr)
			lPort := ntohsUint32(row.LocalPort)
			if lPort == localAddr.Port() && (lAddr == localAddr.Addr() || lAddr.IsUnspecified()) {
				return row.OwningPid, true
			}
		}
		return 0, false
	})
}

func lookupProcessPath(pid uint32) string {
	h, _, _ := procOpenProcess.Call(
		uintptr(processQueryLimitedInformation),
		0,
		uintptr(pid),
	)
	if h == 0 {
		return ""
	}
	defer procCloseHandle.Call(h)

	var buf [syscall.MAX_PATH * 2]uint16
	size := uint32(len(buf))
	ret, _, _ := procQueryFullProcessImageW.Call(
		h,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if ret == 0 || size == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

func ipv4FromUint32(v uint32) netip.Addr {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func ntohsUint32(v uint32) uint16 {
	return uint16(v>>8)&0x00ff | uint16(v<<8)&0xff00
}
