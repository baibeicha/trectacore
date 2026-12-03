package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
)

// Pure-Go NETLINK_ROUTE message constants matching Linux uapi/linux/rtnetlink.h
// so message encoding can be verified on every host platform without CGO.
const (
	nlMsgAlignTo    = 4
	nlMsgHdrLen     = 16
	nlRtAttrHdrLen  = 4
	nlErrPayloadLen = 20 // errno (4) + failed nlmsghdr (16)

	nlMsgNoop  uint16 = 0x1
	nlMsgError uint16 = 0x2
	nlMsgDone  uint16 = 0x3

	nlRtmNewLink  uint16 = 16
	nlRtmNewAddr  uint16 = 20
	nlRtmNewRoute uint16 = 24
	nlRtmDelRoute uint16 = 25
	nlRtmGetRoute uint16 = 26

	nlmFRequest uint16 = 0x01
	nlmFAck     uint16 = 0x04
	nlmFRoot    uint16 = 0x100
	nlmFMatch   uint16 = 0x200
	nlmFDump    uint16 = nlmFRoot | nlmFMatch
	nlmFReplace uint16 = 0x100
	nlmFCreate  uint16 = 0x400

	nlAfUnspec uint8 = 0
	nlAfInet   uint8 = 2

	nlIffUp uint32 = 0x1

	nlIflaMTU uint16 = 4

	nlIfaAddress uint16 = 1
	nlIfaLocal   uint16 = 2

	nlRtTableMain   uint8 = 254
	nlRtProtBoot    uint8 = 3
	nlRtScopeUniv   uint8 = 0
	nlRtScopeLink   uint8 = 253
	nlRtTypeUnicast uint8 = 1

	nlRtaDst      uint16 = 1
	nlRtaOif      uint16 = 4
	nlRtaGateway  uint16 = 5
	nlRtaPriority uint16 = 6

	nlMsgFlagMulti uint16 = 0x0002
)

// Diagnostic reports TUN platform readiness, binary path/privilege status, and actionable fixes.
type Diagnostic struct {
	OS            string
	ExePath       string
	RealExePath   string
	InSudoPath    bool
	SymlinkTarget string
	IsRoot        bool
	HasCapNetAdm  bool
	TunDeviceOK   bool
	TunDeviceErr  string
	HasIPCmd      bool
	DNSMode       string
	DNSWritable   bool
	DNSErr        string
	Ready         bool
	Issues        []string
	Hints         []string
}

func nlAlign(n int) int {
	return (n + nlMsgAlignTo - 1) &^ (nlMsgAlignTo - 1)
}

func nlAppendAttr(dst []byte, attrType uint16, payload []byte) []byte {
	attrLen := nlRtAttrHdrLen + len(payload)
	aligned := nlAlign(attrLen)
	start := len(dst)
	dst = append(dst, make([]byte, aligned)...)
	binary.NativeEndian.PutUint16(dst[start:start+2], uint16(attrLen))
	binary.NativeEndian.PutUint16(dst[start+2:start+4], attrType)
	copy(dst[start+nlRtAttrHdrLen:], payload)
	return dst
}

func nlAppendUint32Attr(dst []byte, attrType uint16, val uint32) []byte {
	var buf [4]byte
	binary.NativeEndian.PutUint32(buf[:], val)
	return nlAppendAttr(dst, attrType, buf[:])
}

func buildNetlinkMsg(msgType, flags uint16, seq uint32, body []byte) []byte {
	totalLen := nlMsgHdrLen + len(body)
	buf := make([]byte, nlAlign(totalLen))
	binary.NativeEndian.PutUint32(buf[0:4], uint32(totalLen))
	binary.NativeEndian.PutUint16(buf[4:6], msgType)
	binary.NativeEndian.PutUint16(buf[6:8], flags)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], 0) // kernel pid
	copy(buf[nlMsgHdrLen:], body)
	return buf
}

// encodeNetlinkLinkMsg builds RTM_NEWLINK setting interface UP/DOWN flag and MTU.
func encodeNetlinkLinkMsg(seq uint32, ifIndex int, mtu int, up bool) []byte {
	// struct ifinfomsg: family(1) + pad(1) + type(2) + index(4) + flags(4) + change(4) = 16 bytes
	var body [16]byte
	body[0] = nlAfUnspec
	binary.NativeEndian.PutUint32(body[4:8], uint32(ifIndex))
	var ifFlags uint32
	if up {
		ifFlags = nlIffUp
	}
	binary.NativeEndian.PutUint32(body[8:12], ifFlags)
	binary.NativeEndian.PutUint32(body[12:16], nlIffUp)

	payload := body[:]
	if mtu > 0 {
		payload = nlAppendUint32Attr(payload, nlIflaMTU, uint32(mtu))
	}
	return buildNetlinkMsg(nlRtmNewLink, nlmFRequest|nlmFAck, seq, payload)
}

// encodeNetlinkIPv4AddrMsg builds RTM_NEWADDR replacing the primary IPv4 CIDR on ifIndex.
func encodeNetlinkIPv4AddrMsg(seq uint32, ifIndex int, prefix netip.Prefix) ([]byte, error) {
	if !prefix.Addr().Is4() {
		return nil, fmt.Errorf("tun: netlink addr requires IPv4, got %q", prefix)
	}
	ip4 := prefix.Addr().As4()
	// struct ifaddrmsg: family(1) + prefixlen(1) + flags(1) + scope(1) + index(4) = 8 bytes
	var body [8]byte
	body[0] = nlAfInet
	body[1] = uint8(prefix.Bits())
	body[2] = 0
	body[3] = nlRtScopeUniv
	binary.NativeEndian.PutUint32(body[4:8], uint32(ifIndex))

	payload := body[:]
	payload = nlAppendAttr(payload, nlIfaLocal, ip4[:])
	payload = nlAppendAttr(payload, nlIfaAddress, ip4[:])
	return buildNetlinkMsg(nlRtmNewAddr, nlmFRequest|nlmFAck|nlmFCreate|nlmFReplace, seq, payload), nil
}

// encodeNetlinkIPv4RouteMsg builds RTM_NEWROUTE or RTM_DELROUTE for dst via optional gw/oif/metric.
func encodeNetlinkIPv4RouteMsg(seq uint32, add bool, dst netip.Prefix, gw netip.Addr, oif int, metric uint32) ([]byte, error) {
	if !dst.Addr().Is4() {
		return nil, fmt.Errorf("tun: netlink route requires IPv4 dst, got %q", dst)
	}
	dst = dst.Masked()
	// struct rtmsg: 12 bytes
	var body [12]byte
	body[0] = nlAfInet
	body[1] = uint8(dst.Bits())
	body[2] = 0 // src_len
	body[3] = 0 // tos
	body[4] = nlRtTableMain
	body[5] = nlRtProtBoot
	body[6] = nlRtScopeUniv
	if !gw.IsValid() && oif > 0 {
		body[6] = nlRtScopeLink
	}
	body[7] = nlRtTypeUnicast
	// flags[8:12] = 0

	payload := body[:]
	if dst.Bits() > 0 {
		d4 := dst.Addr().As4()
		payload = nlAppendAttr(payload, nlRtaDst, d4[:])
	}
	if gw.IsValid() && gw.Is4() {
		g4 := gw.As4()
		payload = nlAppendAttr(payload, nlRtaGateway, g4[:])
	}
	if oif > 0 {
		payload = nlAppendUint32Attr(payload, nlRtaOif, uint32(oif))
	}
	if metric > 0 {
		payload = nlAppendUint32Attr(payload, nlRtaPriority, metric)
	}

	msgType := nlRtmDelRoute
	flags := nlmFRequest | nlmFAck
	if add {
		msgType = nlRtmNewRoute
		flags |= nlmFCreate | nlmFReplace
	}
	return buildNetlinkMsg(msgType, flags, seq, payload), nil
}

// encodeNetlinkRouteDumpReq builds RTM_GETROUTE | NLM_F_DUMP request for IPv4 routing table.
func encodeNetlinkRouteDumpReq(seq uint32) []byte {
	var body [12]byte
	body[0] = nlAfInet
	body[4] = nlRtTableMain
	return buildNetlinkMsg(nlRtmGetRoute, nlmFRequest|nlmFDump, seq, body[:])
}

// parseNetlinkAck checks a raw buffer of netlink messages matching seq and returns
// done=true with errno (0 for success, positive Linux errno value for kernel errors).
func parseNetlinkAck(data []byte, seq uint32) (done bool, errno int, err error) {
	offset := 0
	for offset+nlMsgHdrLen <= len(data) {
		msgLen := int(binary.NativeEndian.Uint32(data[offset : offset+4]))
		msgType := binary.NativeEndian.Uint16(data[offset+4 : offset+6])
		msgSeq := binary.NativeEndian.Uint32(data[offset+8 : offset+12])
		if msgLen < nlMsgHdrLen || offset+msgLen > len(data) {
			return false, 0, fmt.Errorf("tun: truncated netlink message (len=%d avail=%d)", msgLen, len(data)-offset)
		}
		payload := data[offset+nlMsgHdrLen : offset+msgLen]
		if msgSeq == seq || msgSeq == 0 {
			switch msgType {
			case nlMsgNoop:
			case nlMsgDone:
				return true, 0, nil
			case nlMsgError:
				if len(payload) < 4 {
					return false, 0, fmt.Errorf("tun: short NLMSG_ERROR payload")
				}
				code := int32(binary.NativeEndian.Uint32(payload[0:4]))
				if code < 0 {
					return true, int(-code), nil
				}
				return true, 0, nil
			}
		}
		offset += nlAlign(msgLen)
	}
	return false, 0, nil
}

// parseNetlinkRouteDumpDefault scans a multipart RTM_NEWROUTE dump and extracts the
// lowest-metric IPv4 default route (dst_len == 0) skipping ifIndex == skipOIF.
func parseNetlinkRouteDumpDefault(data []byte, ifNameByIdx func(int) string, shouldSkipIf func(string) bool) (gw netip.Addr, dev string, ok bool, done bool) {
	bestMetric := int(^uint(0) >> 1)
	offset := 0
	for offset+nlMsgHdrLen <= len(data) {
		msgLen := int(binary.NativeEndian.Uint32(data[offset : offset+4]))
		msgType := binary.NativeEndian.Uint16(data[offset+4 : offset+6])
		msgFlags := binary.NativeEndian.Uint16(data[offset+6 : offset+8])
		if msgLen < nlMsgHdrLen || offset+msgLen > len(data) {
			break
		}
		if msgType == nlMsgDone {
			done = true
			break
		}
		if msgFlags&nlMsgFlagMulti == 0 && msgType == nlMsgError {
			done = true
			break
		}
		payload := data[offset+nlMsgHdrLen : offset+msgLen]
		if msgType == nlRtmNewRoute && len(payload) >= 12 {
			family := payload[0]
			dstLen := payload[1]
			table := payload[4]
			rtype := payload[7]
			if family == nlAfInet && dstLen == 0 && table == nlRtTableMain && rtype == nlRtTypeUnicast {
				var curGW netip.Addr
				var oif int
				curMetric := 0
				attrs := payload[12:]
				for len(attrs) >= nlRtAttrHdrLen {
					aLen := int(binary.NativeEndian.Uint16(attrs[0:2]))
					aType := binary.NativeEndian.Uint16(attrs[2:4])
					if aLen < nlRtAttrHdrLen || aLen > len(attrs) {
						break
					}
					val := attrs[nlRtAttrHdrLen:aLen]
					switch aType {
					case nlRtaGateway:
						if len(val) == 4 {
							curGW = netip.AddrFrom4([4]byte(val))
						}
					case nlRtaOif:
						if len(val) == 4 {
							oif = int(binary.NativeEndian.Uint32(val))
						}
					case nlRtaPriority:
						if len(val) == 4 {
							curMetric = int(binary.NativeEndian.Uint32(val))
						}
					}
					step := nlAlign(aLen)
					if step > len(attrs) {
						break
					}
					attrs = attrs[step:]
				}
				var curDev string
				if ifNameByIdx != nil && oif > 0 {
					curDev = ifNameByIdx(oif)
				}
				if (curDev != "" || curGW.IsValid()) && (shouldSkipIf == nil || !shouldSkipIf(curDev)) {
					if !ok || curMetric < bestMetric {
						bestMetric = curMetric
						gw = curGW
						dev = curDev
						ok = true
					}
				}
			}
		}
		offset += nlAlign(msgLen)
	}
	return gw, dev, ok, done
}

// parseProcNetRouteDefaultGateway parses Linux /proc/net/route and returns both
// the gateway IPv4 address (empty if on-link) and device name of the lowest-metric
// active default route passing shouldSkipIf.
func parseProcNetRouteDefaultGateway(content string, shouldSkipIf func(string) bool) (gw netip.Addr, dev string, ok bool) {
	bestMetric := int(^uint(0) >> 1)
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		ifname := fields[0]
		if ifname == "Iface" || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		if shouldSkipIf != nil && shouldSkipIf(ifname) {
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			metric = bestMetric - 1
		}
		var curGW netip.Addr
		if rawGW, gerr := strconv.ParseUint(fields[2], 16, 32); gerr == nil && rawGW != 0 {
			var b [4]byte
			binary.NativeEndian.PutUint32(b[:], uint32(rawGW))
			curGW = netip.AddrFrom4(b)
		}
		if !ok || metric < bestMetric {
			bestMetric = metric
			gw = curGW
			dev = ifname
			ok = true
		}
	}
	return gw, dev, ok
}

// hasCapInProcStatus checks Linux /proc/self/status CapEff hex bitmask for capBit (e.g. 12 for CAP_NET_ADMIN).
func hasCapInProcStatus(statusContent string, capBit int) bool {
	if capBit < 0 || capBit >= 64 {
		return false
	}
	for _, line := range strings.Split(statusContent, "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		mask, err := strconv.ParseUint(hexStr, 16, 64)
		if err != nil {
			return false
		}
		return (mask & (1 << uint(capBit))) != 0
	}
	return false
}

func isTrectaTUNOrLoopback(name string) bool {
	if name == "" || name == "lo" {
		return true
	}
	return strings.HasPrefix(name, "trecta")
}

// non-Linux helper default for Diagnostic when Diagnose() runs on other OSes.
func baseDiagnostic(exePath, realPath string) Diagnostic {
	return Diagnostic{
		OS:          runtime.GOOS,
		ExePath:     exePath,
		RealExePath: realPath,
	}
}
