package geo

import (
	"errors"
	"fmt"
	"net/netip"
)

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

var (
	errProtoTruncated = errors.New("protobuf data truncated")
	errProtoInvalid   = errors.New("invalid protobuf wire format")
)

func readVarint(b []byte) (uint64, int, error) {
	var x uint64
	var s uint
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		if c < 0x80 {
			if i == 9 && c > 1 {
				return 0, 0, errProtoInvalid
			}
			return x | uint64(c)<<s, i + 1, nil
		}
		x |= uint64(c&0x7f) << s
		s += 7
	}
	if len(b) >= 10 {
		return 0, 0, errProtoInvalid
	}
	return 0, 0, errProtoTruncated
}

func readTag(b []byte) (fieldNum uint64, wireType uint64, n int, err error) {
	v, n, err := readVarint(b)
	if err != nil {
		return 0, 0, 0, err
	}
	fieldNum = v >> 3
	wireType = v & 0x7
	if fieldNum == 0 {
		return 0, 0, 0, errProtoInvalid
	}
	return fieldNum, wireType, n, nil
}

func readBytesField(b []byte) ([]byte, int, error) {
	l, n, err := readVarint(b)
	if err != nil {
		return nil, 0, err
	}
	rem := uint64(len(b) - n)
	if l > rem {
		return nil, 0, errProtoTruncated
	}
	end := n + int(l)
	return b[n:end], end, nil
}

func skipProtoField(b []byte, wireType uint64) (int, error) {
	switch wireType {
	case wireVarint:
		_, n, err := readVarint(b)
		return n, err
	case wireFixed64:
		if len(b) < 8 {
			return 0, errProtoTruncated
		}
		return 8, nil
	case wireBytes:
		_, n, err := readBytesField(b)
		return n, err
	case wireFixed32:
		if len(b) < 4 {
			return 0, errProtoTruncated
		}
		return 4, nil
	default:
		return 0, fmt.Errorf("%w: unsupported wire type %d", errProtoInvalid, wireType)
	}
}

// parseGeoIPDat decodes a V2Ray/Xray GeoIPList protobuf payload.
func parseGeoIPDat(data []byte) (*ipTable, error) {
	b := newIPTableBuilder()
	pos := 0
	for pos < len(data) {
		fn, wt, n, err := readTag(data[pos:])
		if err != nil {
			return nil, err
		}
		pos += n
		if fn == 1 && wt == wireBytes {
			entryBytes, m, err := readBytesField(data[pos:])
			if err != nil {
				return nil, err
			}
			pos += m
			if err := decodeGeoIPMessage(b, entryBytes); err != nil {
				return nil, err
			}
			continue
		}
		m, err := skipProtoField(data[pos:], wt)
		if err != nil {
			return nil, err
		}
		pos += m
	}
	return b.build(), nil
}

func decodeGeoIPMessage(b *ipTableBuilder, msg []byte) error {
	var (
		code    string
		inverse bool
		cidrs   [][]byte
	)
	pos := 0
	for pos < len(msg) {
		fn, wt, n, err := readTag(msg[pos:])
		if err != nil {
			return err
		}
		pos += n
		switch {
		case fn == 1 && wt == wireBytes:
			raw, m, err := readBytesField(msg[pos:])
			if err != nil {
				return err
			}
			pos += m
			code = normalizeCode(string(raw))
		case fn == 2 && wt == wireBytes:
			raw, m, err := readBytesField(msg[pos:])
			if err != nil {
				return err
			}
			pos += m
			cidrs = append(cidrs, raw)
		case fn == 3 && wt == wireVarint:
			v, m, err := readVarint(msg[pos:])
			if err != nil {
				return err
			}
			pos += m
			inverse = v != 0
		default:
			m, err := skipProtoField(msg[pos:], wt)
			if err != nil {
				return err
			}
			pos += m
		}
	}
	if code == "" {
		return nil
	}
	for _, rawCIDR := range cidrs {
		pfx, err := decodeCIDRMessage(rawCIDR)
		if err != nil {
			return fmt.Errorf("geoip entry %q: %w", code, err)
		}
		b.addPrefix(code, inverse, pfx)
	}
	return nil
}

func decodeCIDRMessage(msg []byte) (netip.Prefix, error) {
	var (
		ipBytes []byte
		prefix  uint32
	)
	pos := 0
	for pos < len(msg) {
		fn, wt, n, err := readTag(msg[pos:])
		if err != nil {
			return netip.Prefix{}, err
		}
		pos += n
		switch {
		case fn == 1 && wt == wireBytes:
			raw, m, err := readBytesField(msg[pos:])
			if err != nil {
				return netip.Prefix{}, err
			}
			pos += m
			ipBytes = raw
		case fn == 2 && wt == wireVarint:
			v, m, err := readVarint(msg[pos:])
			if err != nil {
				return netip.Prefix{}, err
			}
			pos += m
			prefix = uint32(v)
		default:
			m, err := skipProtoField(msg[pos:], wt)
			if err != nil {
				return netip.Prefix{}, err
			}
			pos += m
		}
	}
	switch len(ipBytes) {
	case 4:
		if prefix > 32 {
			return netip.Prefix{}, fmt.Errorf("invalid ipv4 prefix length %d", prefix)
		}
		var a [4]byte
		copy(a[:], ipBytes)
		return netip.PrefixFrom(netip.AddrFrom4(a), int(prefix)), nil
	case 16:
		if prefix > 128 {
			return netip.Prefix{}, fmt.Errorf("invalid ipv6 prefix length %d", prefix)
		}
		var a [16]byte
		copy(a[:], ipBytes)
		return netip.PrefixFrom(netip.AddrFrom16(a), int(prefix)), nil
	default:
		return netip.Prefix{}, fmt.Errorf("invalid cidr ip length %d", len(ipBytes))
	}
}

// parseGeoSiteDat decodes a V2Ray/Xray GeoSiteList protobuf payload.
func parseGeoSiteDat(data []byte) (map[string]*siteCategory, error) {
	sites := make(map[string]*siteCategory)
	pos := 0
	for pos < len(data) {
		fn, wt, n, err := readTag(data[pos:])
		if err != nil {
			return nil, err
		}
		pos += n
		if fn == 1 && wt == wireBytes {
			entryBytes, m, err := readBytesField(data[pos:])
			if err != nil {
				return nil, err
			}
			pos += m
			if err := decodeGeoSiteMessage(sites, entryBytes); err != nil {
				return nil, err
			}
			continue
		}
		m, err := skipProtoField(data[pos:], wt)
		if err != nil {
			return nil, err
		}
		pos += m
	}
	return sites, nil
}

func decodeGeoSiteMessage(sites map[string]*siteCategory, msg []byte) error {
	var (
		code       string
		rawDomains [][]byte
	)
	pos := 0
	for pos < len(msg) {
		fn, wt, n, err := readTag(msg[pos:])
		if err != nil {
			return err
		}
		pos += n
		switch {
		case fn == 1 && wt == wireBytes:
			raw, m, err := readBytesField(msg[pos:])
			if err != nil {
				return err
			}
			pos += m
			code = normalizeCode(string(raw))
		case fn == 2 && wt == wireBytes:
			raw, m, err := readBytesField(msg[pos:])
			if err != nil {
				return err
			}
			pos += m
			rawDomains = append(rawDomains, raw)
		default:
			m, err := skipProtoField(msg[pos:], wt)
			if err != nil {
				return err
			}
			pos += m
		}
	}
	if code == "" {
		return nil
	}
	sc := sites[code]
	if sc == nil {
		sc = newSiteCategory()
		sites[code] = sc
	}
	for _, rawDom := range rawDomains {
		dtype, val, attrs, err := decodeDomainMessage(rawDom)
		if err != nil {
			return fmt.Errorf("geosite entry %q: %w", code, err)
		}
		if err := sc.addRule(dtype, val, attrs); err != nil {
			return fmt.Errorf("geosite entry %q rule %q: %w", code, val, err)
		}
	}
	return nil
}

func decodeDomainMessage(msg []byte) (domainRuleType, string, []string, error) {
	var (
		dtype domainRuleType
		val   string
		attrs []string
	)
	pos := 0
	for pos < len(msg) {
		fn, wt, n, err := readTag(msg[pos:])
		if err != nil {
			return 0, "", nil, err
		}
		pos += n
		switch {
		case fn == 1 && wt == wireVarint:
			v, m, err := readVarint(msg[pos:])
			if err != nil {
				return 0, "", nil, err
			}
			pos += m
			dtype = domainRuleType(v)
		case fn == 2 && wt == wireBytes:
			raw, m, err := readBytesField(msg[pos:])
			if err != nil {
				return 0, "", nil, err
			}
			pos += m
			val = string(raw)
		case fn == 3 && wt == wireBytes:
			raw, m, err := readBytesField(msg[pos:])
			if err != nil {
				return 0, "", nil, err
			}
			pos += m
			key, active, err := decodeDomainAttrMessage(raw)
			if err != nil {
				return 0, "", nil, err
			}
			if active && key != "" {
				attrs = append(attrs, key)
			}
		default:
			m, err := skipProtoField(msg[pos:], wt)
			if err != nil {
				return 0, "", nil, err
			}
			pos += m
		}
	}
	return dtype, val, attrs, nil
}

func decodeDomainAttrMessage(msg []byte) (key string, active bool, err error) {
	active = true // default true when attribute key is present without explicit bool_value=false
	hasBool := false
	boolVal := false
	pos := 0
	for pos < len(msg) {
		fn, wt, n, err := readTag(msg[pos:])
		if err != nil {
			return "", false, err
		}
		pos += n
		switch {
		case fn == 1 && wt == wireBytes:
			raw, m, err := readBytesField(msg[pos:])
			if err != nil {
				return "", false, err
			}
			pos += m
			key = normalizeCode(string(raw))
		case fn == 2 && wt == wireVarint:
			v, m, err := readVarint(msg[pos:])
			if err != nil {
				return "", false, err
			}
			pos += m
			hasBool = true
			boolVal = v != 0
		case fn == 3 && wt == wireVarint:
			_, m, err := readVarint(msg[pos:])
			if err != nil {
				return "", false, err
			}
			pos += m
		default:
			m, err := skipProtoField(msg[pos:], wt)
			if err != nil {
				return "", false, err
			}
			pos += m
		}
	}
	if hasBool {
		active = boolVal
	}
	return key, active, nil
}
