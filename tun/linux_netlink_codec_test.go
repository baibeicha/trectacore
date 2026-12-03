package tun

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestEncodeNetlinkLinkAndAddrMsgs(t *testing.T) {
	linkMsg := encodeNetlinkLinkMsg(7, 42, 1500, true)
	if got := binary.NativeEndian.Uint32(linkMsg[0:4]); got != uint32(len(linkMsg)) {
		t.Fatalf("link nlmsg_len = %d, want %d", got, len(linkMsg))
	}
	if got := binary.NativeEndian.Uint16(linkMsg[4:6]); got != nlRtmNewLink {
		t.Fatalf("link type = %d, want %d", got, nlRtmNewLink)
	}
	if got := binary.NativeEndian.Uint32(linkMsg[8:12]); got != 7 {
		t.Fatalf("link seq = %d, want 7", got)
	}
	if got := binary.NativeEndian.Uint32(linkMsg[nlMsgHdrLen+4 : nlMsgHdrLen+8]); got != 42 {
		t.Fatalf("ifindex = %d, want 42", got)
	}
	if got := binary.NativeEndian.Uint32(linkMsg[nlMsgHdrLen+8 : nlMsgHdrLen+12]); got != nlIffUp {
		t.Fatalf("ifflags = %d, want IFF_UP", got)
	}

	addrMsg, err := encodeNetlinkIPv4AddrMsg(8, 42, netip.MustParsePrefix("198.18.0.1/15"))
	if err != nil {
		t.Fatalf("encodeNetlinkIPv4AddrMsg: %v", err)
	}
	if got := binary.NativeEndian.Uint16(addrMsg[4:6]); got != nlRtmNewAddr {
		t.Fatalf("addr type = %d, want %d", got, nlRtmNewAddr)
	}
	if addrMsg[nlMsgHdrLen] != nlAfInet || addrMsg[nlMsgHdrLen+1] != 15 {
		t.Fatalf("ifaddrmsg family/prefixlen = (%d,%d), want (AF_INET,15)", addrMsg[nlMsgHdrLen], addrMsg[nlMsgHdrLen+1])
	}
	if _, err := encodeNetlinkIPv4AddrMsg(9, 42, netip.MustParsePrefix("fd00::1/64")); err == nil {
		t.Fatal("expected error for IPv6 addr prefix")
	}
}

func TestEncodeNetlinkRouteAndAckParsing(t *testing.T) {
	routeMsg, err := encodeNetlinkIPv4RouteMsg(11, true, netip.MustParsePrefix("128.0.0.0/1"), netip.Addr{}, 5, 1)
	if err != nil {
		t.Fatalf("encodeNetlinkIPv4RouteMsg: %v", err)
	}
	if got := binary.NativeEndian.Uint16(routeMsg[4:6]); got != nlRtmNewRoute {
		t.Fatalf("route type = %d, want %d", got, nlRtmNewRoute)
	}
	if routeMsg[nlMsgHdrLen+1] != 1 {
		t.Fatalf("dst_len = %d, want 1", routeMsg[nlMsgHdrLen+1])
	}

	// Build ACK (errno == 0)
	var ackBody [nlErrPayloadLen]byte
	ackOK := buildNetlinkMsg(nlMsgError, 0, 11, ackBody[:])
	done, errno, err := parseNetlinkAck(ackOK, 11)
	if err != nil || !done || errno != 0 {
		t.Fatalf("ackOK parsed as done=%v errno=%d err=%v, want done=true errno=0", done, errno, err)
	}

	// Build EPERM (-1)
	var errBody [nlErrPayloadLen]byte
	binary.NativeEndian.PutUint32(errBody[0:4], ^uint32(0))
	ackErr := buildNetlinkMsg(nlMsgError, 0, 12, errBody[:])
	done, errno, err = parseNetlinkAck(ackErr, 12)
	if err != nil || !done || errno != 1 {
		t.Fatalf("ackErr parsed as done=%v errno=%d err=%v, want done=true errno=1", done, errno, err)
	}
}

func TestParseProcNetRouteDefaultGateway(t *testing.T) {
	// 192.168.1.1 in native little-endian hex is 0101A8C0.
	var gwBytes [4]byte
	copy(gwBytes[:], netip.MustParseAddr("192.168.1.1").AsSlice())
	gwHex := binary.NativeEndian.Uint32(gwBytes[:])

	proc := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"trecta0\t00000000\t00000000\t0003\t0\t0\t1\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t" + formatHexUint32(gwHex) + "\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"wlan0\t00000000\t" + formatHexUint32(gwHex) + "\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"

	gw, dev, ok := parseProcNetRouteDefaultGateway(proc, isTrectaTUNOrLoopback)
	if !ok {
		t.Fatal("expected to find default route")
	}
	if dev != "eth0" || gw != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("got (%v, %q), want (192.168.1.1, eth0)", gw, dev)
	}

	if !hasCapInProcStatus("Name:\ttrecta\nCapEff:\t0000000000001000\n", 12) {
		t.Fatal("expected CAP_NET_ADMIN bit 12 detected")
	}
	if hasCapInProcStatus("Name:\ttrecta\nCapEff:\t0000000000000000\n", 12) {
		t.Fatal("expected CAP_NET_ADMIN false for zero mask")
	}
}

func formatHexUint32(v uint32) string {
	const hex = "0123456789ABCDEF"
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = hex[v&0xF]
		v >>= 4
	}
	return string(b[:])
}
