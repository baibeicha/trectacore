//go:build windows

package process

import (
	"encoding/binary"
	"net/netip"
	"strings"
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
)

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

func getExtendedTable(proc *syscall.LazyProc, af, tableClass uint32) ([]byte, bool) {
	var size uint32
	ret, _, _ := proc.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(af),
		uintptr(tableClass),
		0,
	)
	if ret != errInsufficientBuffer && ret != 0 {
		return nil, false
	}
	if size < 4 {
		return nil, false
	}
	buf := make([]byte, size)
	ret, _, _ = proc.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(af),
		uintptr(tableClass),
		0,
	)
	if ret != 0 {
		return nil, false
	}
	return buf, true
}

func lookupTCP4(localAddr, remoteAddr netip.AddrPort) (uint32, bool) {
	buf, ok := getExtendedTable(procGetExtendedTcpTable, afINET, tcpTableOwnerPIDAll)
	if !ok || len(buf) < 4 {
		return 0, false
	}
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
}

func lookupTCP6(localAddr, remoteAddr netip.AddrPort) (uint32, bool) {
	buf, ok := getExtendedTable(procGetExtendedTcpTable, afINET6, tcpTableOwnerPIDAll)
	if !ok || len(buf) < 4 {
		return 0, false
	}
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
}

func lookupUDP4(localAddr netip.AddrPort) (uint32, bool) {
	buf, ok := getExtendedTable(procGetExtendedUdpTable, afINET, udpTableOwnerPIDAll)
	if !ok || len(buf) < 4 {
		return 0, false
	}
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
}

func lookupUDP6(localAddr netip.AddrPort) (uint32, bool) {
	buf, ok := getExtendedTable(procGetExtendedUdpTable, afINET6, udpTableOwnerPIDAll)
	if !ok || len(buf) < 4 {
		return 0, false
	}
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
