package masque

import (
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/quic-go/quic-go/quicvarint"
)

const (
	// CapsuleTypeDatagram is the RFC 9297 DATAGRAM capsule type (0x00).
	CapsuleTypeDatagram uint64 = 0x00

	// CapsuleTypeAddressAssign is the RFC 9484 ADDRESS_ASSIGN capsule type (0x01).
	CapsuleTypeAddressAssign uint64 = 0x01

	// CapsuleTypeAddressRequest is the RFC 9484 ADDRESS_REQUEST capsule type (0x02).
	CapsuleTypeAddressRequest uint64 = 0x02

	// CapsuleTypeRouteAdvertisement is the RFC 9484 ROUTE_ADVERTISEMENT capsule type (0x03).
	CapsuleTypeRouteAdvertisement uint64 = 0x03

	// maxCapsulePayloadLen bounds capsule allocation to avoid OOM on malformed frames.
	maxCapsulePayloadLen = 1 << 20 // 1 MiB
)

// ErrInvalidCapsule indicates a malformed HTTP/3 capsule or datagram payload.
var ErrInvalidCapsule = errors.New("masque: invalid capsule")

// WriteCapsule encodes and writes an RFC 9297 HTTP capsule:
// Capsule Type (varint) || Capsule Length (varint) || Capsule Value.
func WriteCapsule(w io.Writer, capsuleType uint64, payload []byte) error {
	if w == nil {
		return errors.New("masque: nil writer")
	}
	hdrLen := quicvarint.Len(capsuleType) + quicvarint.Len(uint64(len(payload)))
	buf := make([]byte, 0, hdrLen+len(payload))
	buf = quicvarint.Append(buf, capsuleType)
	buf = quicvarint.Append(buf, uint64(len(payload)))
	buf = append(buf, payload...)
	_, err := w.Write(buf)
	return err
}

// ReadCapsule reads and decodes an RFC 9297 HTTP capsule from r.
func ReadCapsule(r io.Reader) (uint64, []byte, error) {
	if r == nil {
		return 0, nil, errors.New("masque: nil reader")
	}
	vr := quicvarint.NewReader(r)
	capsuleType, err := quicvarint.Read(vr)
	if err != nil {
		return 0, nil, err
	}
	length, err := quicvarint.Read(vr)
	if err != nil {
		return 0, nil, err
	}
	if length > maxCapsulePayloadLen {
		return 0, nil, fmt.Errorf("%w: length %d exceeds limit %d", ErrInvalidCapsule, length, maxCapsulePayloadLen)
	}
	payload := make([]byte, int(length))
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return capsuleType, payload, nil
}

// AppendDatagramPayload prepends the QUIC varint contextID to data into dst.
func AppendDatagramPayload(dst []byte, contextID uint64, data []byte) []byte {
	dst = quicvarint.Append(dst, contextID)
	dst = append(dst, data...)
	return dst
}

// ParseDatagramPayload decodes the leading QUIC varint contextID and returns the remaining payload.
func ParseDatagramPayload(raw []byte) (uint64, []byte, error) {
	ctxID, n, err := quicvarint.Parse(raw)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: parse context id: %v", ErrInvalidCapsule, err)
	}
	return ctxID, raw[n:], nil
}

// AssignedAddress represents an RFC 9484 ADDRESS_ASSIGN / ADDRESS_REQUEST entry.
type AssignedAddress struct {
	RequestID uint64
	Prefix    netip.Prefix
}

// ParseAddressAssign decodes an RFC 9484 ADDRESS_ASSIGN (0x01) capsule payload.
func ParseAddressAssign(payload []byte) ([]AssignedAddress, error) {
	var out []AssignedAddress
	b := payload
	for len(b) > 0 {
		reqID, n, err := quicvarint.Parse(b)
		if err != nil {
			return nil, fmt.Errorf("%w: address assign request id: %v", ErrInvalidCapsule, err)
		}
		b = b[n:]
		if len(b) < 2 {
			return nil, fmt.Errorf("%w: truncated address assign entry", ErrInvalidCapsule)
		}
		ipVer := b[0]
		b = b[1:]
		var addrLen int
		switch ipVer {
		case 4:
			addrLen = 4
		case 6:
			addrLen = 16
		default:
			return nil, fmt.Errorf("%w: unsupported IP version %d", ErrInvalidCapsule, ipVer)
		}
		if len(b) < addrLen+1 {
			return nil, fmt.Errorf("%w: truncated IPv%d address", ErrInvalidCapsule, ipVer)
		}
		var addr netip.Addr
		if ipVer == 4 {
			var a4 [4]byte
			copy(a4[:], b[:4])
			addr = netip.AddrFrom4(a4)
		} else {
			var a16 [16]byte
			copy(a16[:], b[:16])
			addr = netip.AddrFrom16(a16)
		}
		b = b[addrLen:]
		prefixLen := int(b[0])
		b = b[1:]
		if prefixLen > addr.BitLen() {
			return nil, fmt.Errorf("%w: invalid prefix length %d for IPv%d", ErrInvalidCapsule, prefixLen, ipVer)
		}
		out = append(out, AssignedAddress{
			RequestID: reqID,
			Prefix:    netip.PrefixFrom(addr, prefixLen),
		})
	}
	return out, nil
}

// EncodeAddressAssign encodes an RFC 9484 ADDRESS_ASSIGN (0x01) or ADDRESS_REQUEST (0x02) payload.
func EncodeAddressAssign(addrs []AssignedAddress) []byte {
	var buf []byte
	for _, a := range addrs {
		buf = quicvarint.Append(buf, a.RequestID)
		addr := a.Prefix.Addr().Unmap()
		if addr.Is4() {
			buf = append(buf, 4)
			a4 := addr.As4()
			buf = append(buf, a4[:]...)
		} else {
			buf = append(buf, 6)
			a16 := addr.As16()
			buf = append(buf, a16[:]...)
		}
		buf = append(buf, byte(a.Prefix.Bits()))
	}
	return buf
}

// IPRoute represents an RFC 9484 ROUTE_ADVERTISEMENT (0x03) address range.
type IPRoute struct {
	StartIP    netip.Addr
	EndIP      netip.Addr
	IPProtocol uint8
}

// ParseRouteAdvertisement decodes an RFC 9484 ROUTE_ADVERTISEMENT (0x03) capsule payload.
func ParseRouteAdvertisement(payload []byte) ([]IPRoute, error) {
	var out []IPRoute
	b := payload
	for len(b) > 0 {
		ipVer := b[0]
		b = b[1:]
		var addrLen int
		switch ipVer {
		case 4:
			addrLen = 4
		case 6:
			addrLen = 16
		default:
			return nil, fmt.Errorf("%w: unsupported route IP version %d", ErrInvalidCapsule, ipVer)
		}
		if len(b) < addrLen*2+1 {
			return nil, fmt.Errorf("%w: truncated route advertisement entry", ErrInvalidCapsule)
		}
		start, _ := netip.AddrFromSlice(b[:addrLen])
		b = b[addrLen:]
		end, _ := netip.AddrFromSlice(b[:addrLen])
		b = b[addrLen:]
		proto := b[0]
		b = b[1:]
		out = append(out, IPRoute{
			StartIP:    start,
			EndIP:      end,
			IPProtocol: proto,
		})
	}
	return out, nil
}
