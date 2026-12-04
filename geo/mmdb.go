package geo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

var mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")

const (
	mmdbMaxMarkerTail  = 128 * 1024
	mmdbMaxPtrDepth    = 32
	mmdbSeparatorBytes = 16
)

const (
	mmdbTypeExtended = 0
	mmdbTypePointer  = 1
	mmdbTypeString   = 2
	mmdbTypeDouble   = 3
	mmdbTypeBytes    = 4
	mmdbTypeUint16   = 5
	mmdbTypeUint32   = 6
	mmdbTypeMap      = 7
	mmdbTypeInt32    = 8
	mmdbTypeUint64   = 9
	mmdbTypeUint128  = 10
	mmdbTypeArray    = 11
	mmdbTypeContainer = 12
	mmdbTypeEndMarker = 13
	mmdbTypeBool     = 14
	mmdbTypeFloat    = 15
)

type mmdbReader struct {
	data                []byte
	dataSection         []byte
	nodeCount           uint32
	recordSize          uint16
	nodeByteSize        int
	ipVersion           uint16
	ipv4StartNode       uint32
	ipv4MappedStartNode uint32
	codes               map[string]struct{}
	prefixes            int
}

func hasMMDBMarker(data []byte) bool {
	return findMMDBMetadataMarker(data) >= 0
}

func findMMDBMetadataMarker(data []byte) int {
	if len(data) < len(mmdbMetadataMarker) {
		return -1
	}
	start := 0
	if len(data) > mmdbMaxMarkerTail {
		start = len(data) - mmdbMaxMarkerTail
	}
	idx := bytes.LastIndex(data[start:], mmdbMetadataMarker)
	if idx < 0 {
		return -1
	}
	return start + idx
}

func parseMMDB(data []byte) (*mmdbReader, error) {
	markerIdx := findMMDBMetadataMarker(data)
	if markerIdx < 0 {
		return nil, errors.New("metadata marker not found")
	}
	metaOffset := markerIdx + len(mmdbMetadataMarker)
	metaBuf := data[metaOffset:]
	if len(metaBuf) == 0 {
		return nil, errors.New("empty metadata section")
	}

	nodeCount, recordSize, ipVersion, err := decodeMMDBMetadata(metaBuf)
	if err != nil {
		return nil, err
	}
	if nodeCount == 0 {
		return nil, errors.New("node_count must be > 0")
	}
	if recordSize != 24 && recordSize != 28 && recordSize != 32 {
		return nil, fmt.Errorf("unsupported record_size %d", recordSize)
	}
	if ipVersion != 4 && ipVersion != 6 {
		return nil, fmt.Errorf("unsupported ip_version %d", ipVersion)
	}

	nodeByteSize := int(recordSize) / 4
	treeSize64 := uint64(nodeCount) * uint64(nodeByteSize)
	if treeSize64+mmdbSeparatorBytes > uint64(markerIdx) {
		return nil, fmt.Errorf("search tree exceeds file bounds (tree=%d sep=%d marker=%d)", treeSize64, mmdbSeparatorBytes, markerIdx)
	}
	treeSize := int(treeSize64)
	dataSection := data[treeSize+mmdbSeparatorBytes : markerIdx]

	r := &mmdbReader{
		data:         data[:treeSize],
		dataSection:  dataSection,
		nodeCount:    nodeCount,
		recordSize:   recordSize,
		nodeByteSize: nodeByteSize,
		ipVersion:    ipVersion,
		codes:        make(map[string]struct{}),
	}

	if ipVersion == 6 {
		r.ipv4StartNode = r.walkZeroPrefix(96)
		r.ipv4MappedStartNode = r.walkV4MappedPrefix()
	}

	if err := r.collectStats(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *mmdbReader) readNode(node uint32) (left, right uint32) {
	off := int(node) * r.nodeByteSize
	b := r.data[off : off+r.nodeByteSize]
	switch r.recordSize {
	case 24:
		left = uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		right = uint32(b[3])<<16 | uint32(b[4])<<8 | uint32(b[5])
	case 28:
		left = (uint32(b[3]&0xf0) << 20) | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		right = (uint32(b[3]&0x0f) << 24) | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
	case 32:
		left = binary.BigEndian.Uint32(b[0:4])
		right = binary.BigEndian.Uint32(b[4:8])
	}
	return left, right
}

func (r *mmdbReader) walkZeroPrefix(bits int) uint32 {
	node := uint32(0)
	for i := 0; i < bits && node < r.nodeCount; i++ {
		left, _ := r.readNode(node)
		node = left
	}
	return node
}

func (r *mmdbReader) walkV4MappedPrefix() uint32 {
	// ::ffff:0:0/96 => 80 zero bits followed by 16 one bits.
	node := uint32(0)
	for i := 0; i < 80 && node < r.nodeCount; i++ {
		left, _ := r.readNode(node)
		node = left
	}
	for i := 0; i < 16 && node < r.nodeCount; i++ {
		_, right := r.readNode(node)
		node = right
	}
	return node
}

func (r *mmdbReader) lookupCode(ip netip.Addr) string {
	if r == nil || !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()

	if ip.Is4() {
		raw := ip.As4()
		if r.ipVersion == 4 {
			if code := r.walkBits(0, raw[:]); code != "" {
				return code
			}
			return ""
		}
		if code := r.walkBits(r.ipv4StartNode, raw[:]); code != "" {
			return code
		}
		return r.walkBits(r.ipv4MappedStartNode, raw[:])
	}

	if r.ipVersion == 4 {
		return ""
	}
	raw := ip.As16()
	return r.walkBits(0, raw[:])
}

func (r *mmdbReader) walkBits(startNode uint32, addrBytes []byte) string {
	node := startNode
	bitCount := len(addrBytes) * 8
	for i := 0; i < bitCount && node < r.nodeCount; i++ {
		bit := (addrBytes[i>>3] >> (7 - (i & 7))) & 1
		left, right := r.readNode(node)
		if bit == 0 {
			node = left
		} else {
			node = right
		}
	}
	if node <= r.nodeCount {
		return ""
	}
	diff := node - r.nodeCount
	if diff < mmdbSeparatorBytes {
		return ""
	}
	dataOff := int(diff - mmdbSeparatorBytes)
	code, err := extractMMDBCountryCode(r.dataSection, dataOff, 0)
	if err != nil {
		return ""
	}
	return code
}

func (r *mmdbReader) collectStats() error {
	type frame struct {
		node  uint32
		depth uint8
	}
	maxDepth := uint8(32)
	if r.ipVersion == 6 {
		maxDepth = 128
	}
	stack := make([]frame, 1, 128)
	stack[0] = frame{node: 0, depth: 0}
	cache := make(map[uint32]string)

	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if top.depth >= maxDepth {
			return errors.New("search tree exceeds maximum bit depth")
		}
		left, right := r.readNode(top.node)
		for _, child := range [2]uint32{left, right} {
			switch {
			case child < r.nodeCount:
				stack = append(stack, frame{node: child, depth: top.depth + 1})
			case child == r.nodeCount:
				// Empty record.
			default:
				diff := child - r.nodeCount
				if diff < mmdbSeparatorBytes {
					continue
				}
				off := diff - mmdbSeparatorBytes
				if int(off) >= len(r.dataSection) {
					return fmt.Errorf("data offset %d out of bounds", off)
				}
				code, ok := cache[off]
				if !ok {
					var err error
					code, err = extractMMDBCountryCode(r.dataSection, int(off), 0)
					if err != nil {
						return err
					}
					if len(cache) < 65536 {
						cache[off] = code
					}
				}
				if code != "" {
					r.prefixes++
					r.codes[code] = struct{}{}
				}
			}
		}
	}
	return nil
}

func decodeMMDBMetadata(buf []byte) (nodeCount uint32, recordSize, ipVersion uint16, err error) {
	typ, size, pos, err := readMMDBHeader(buf, 0)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("decode metadata header: %w", err)
	}
	if typ != mmdbTypeMap {
		return 0, 0, 0, fmt.Errorf("metadata root type %d, want map (%d)", typ, mmdbTypeMap)
	}

	for i := 0; i < size; i++ {
		key, nextPos, err := readMMDBString(buf, nil, pos, 0)
		if err != nil {
			return 0, 0, 0, fmt.Errorf("decode metadata key: %w", err)
		}
		pos = nextPos

		switch key {
		case "node_count":
			v, next, err := readMMDBUint(buf, nil, pos, 0)
			if err != nil {
				return 0, 0, 0, fmt.Errorf("decode node_count: %w", err)
			}
			nodeCount = uint32(v)
			pos = next
		case "record_size":
			v, next, err := readMMDBUint(buf, nil, pos, 0)
			if err != nil {
				return 0, 0, 0, fmt.Errorf("decode record_size: %w", err)
			}
			recordSize = uint16(v)
			pos = next
		case "ip_version":
			v, next, err := readMMDBUint(buf, nil, pos, 0)
			if err != nil {
				return 0, 0, 0, fmt.Errorf("decode ip_version: %w", err)
			}
			ipVersion = uint16(v)
			pos = next
		default:
			next, err := skipMMDBField(buf, pos, 0)
			if err != nil {
				return 0, 0, 0, fmt.Errorf("skip metadata field %q: %w", key, err)
			}
			pos = next
		}
	}
	return nodeCount, recordSize, ipVersion, nil
}

func extractMMDBCountryCode(data []byte, offset int, depth int) (string, error) {
	if depth > mmdbMaxPtrDepth {
		return "", errors.New("pointer depth exceeded")
	}
	typ, val, pos, err := readMMDBHeader(data, offset)
	if err != nil {
		return "", err
	}
	switch typ {
	case mmdbTypePointer:
		return extractMMDBCountryCode(data, val, depth+1)
	case mmdbTypeString:
		if pos+val > len(data) {
			return "", errors.New("truncated string in mmdb")
		}
		return normalizeCode(string(data[pos : pos+val])), nil
	case mmdbTypeMap:
		var regCode string
		for i := 0; i < val; i++ {
			key, nextPos, err := readMMDBString(data, data, pos, depth+1)
			if err != nil {
				return "", err
			}
			pos = nextPos
			switch key {
			case "country":
				c, err := extractISOCodeFromMap(data, pos, depth+1)
				if err != nil {
					return "", err
				}
				if c != "" {
					return c, nil
				}
			case "registered_country":
				if regCode == "" {
					c, err := extractISOCodeFromMap(data, pos, depth+1)
					if err != nil {
						return "", err
					}
					if c != "" {
						regCode = c
					}
				}
			}
			next, err := skipMMDBField(data, pos, depth+1)
			if err != nil {
				return "", err
			}
			pos = next
		}
		return regCode, nil
	default:
		return "", nil
	}
}

func extractISOCodeFromMap(data []byte, offset int, depth int) (string, error) {
	if depth > mmdbMaxPtrDepth {
		return "", errors.New("pointer depth exceeded")
	}
	typ, val, pos, err := readMMDBHeader(data, offset)
	if err != nil {
		return "", err
	}
	if typ == mmdbTypePointer {
		return extractISOCodeFromMap(data, val, depth+1)
	}
	if typ != mmdbTypeMap {
		return "", nil
	}
	for i := 0; i < val; i++ {
		key, nextPos, err := readMMDBString(data, data, pos, depth+1)
		if err != nil {
			return "", err
		}
		pos = nextPos
		if key == "iso_code" {
			iso, _, err := readMMDBString(data, data, pos, depth+1)
			if err != nil {
				return "", err
			}
			return normalizeCode(iso), nil
		}
		next, err := skipMMDBField(data, pos, depth+1)
		if err != nil {
			return "", err
		}
		pos = next
	}
	return "", nil
}

func readMMDBHeader(buf []byte, offset int) (typ, val, nextOffset int, err error) {
	if offset < 0 || offset >= len(buf) {
		return 0, 0, 0, fmt.Errorf("offset %d out of bounds (len=%d)", offset, len(buf))
	}
	ctrl := buf[offset]
	pos := offset + 1
	typ = int(ctrl >> 5)
	if typ == mmdbTypeExtended {
		if pos >= len(buf) {
			return 0, 0, 0, errors.New("truncated extended type")
		}
		typ = 7 + int(buf[pos])
		pos++
	}

	if typ == mmdbTypePointer {
		ptrSize := int((ctrl >> 3) & 0x3)
		firstThree := uint32(ctrl & 0x7)
		if pos+ptrSize+1 > len(buf) {
			return 0, 0, 0, errors.New("truncated pointer")
		}
		var ptr uint32
		switch ptrSize {
		case 0:
			ptr = (firstThree << 8) | uint32(buf[pos])
			pos += 1
		case 1:
			ptr = ((firstThree << 16) | (uint32(buf[pos]) << 8) | uint32(buf[pos+1])) + 2048
			pos += 2
		case 2:
			ptr = ((firstThree << 24) | (uint32(buf[pos]) << 16) | (uint32(buf[pos+1]) << 8) | uint32(buf[pos+2])) + 526336
			pos += 3
		case 3:
			ptr = binary.BigEndian.Uint32(buf[pos : pos+4])
			pos += 4
		}
		return typ, int(ptr), pos, nil
	}

	sizeField := int(ctrl & 0x1f)
	switch {
	case sizeField < 29:
		val = sizeField
	case sizeField == 29:
		if pos >= len(buf) {
			return 0, 0, 0, errors.New("truncated 1-byte size")
		}
		val = 29 + int(buf[pos])
		pos++
	case sizeField == 30:
		if pos+2 > len(buf) {
			return 0, 0, 0, errors.New("truncated 2-byte size")
		}
		val = 285 + int(binary.BigEndian.Uint16(buf[pos:pos+2]))
		pos += 2
	case sizeField == 31:
		if pos+3 > len(buf) {
			return 0, 0, 0, errors.New("truncated 3-byte size")
		}
		val = 65821 + (int(buf[pos])<<16 | int(buf[pos+1])<<8 | int(buf[pos+2]))
		pos += 3
	}
	return typ, val, pos, nil
}

func readMMDBString(buf, ptrBase []byte, offset int, depth int) (string, int, error) {
	if depth > mmdbMaxPtrDepth {
		return "", 0, errors.New("pointer depth exceeded")
	}
	typ, val, pos, err := readMMDBHeader(buf, offset)
	if err != nil {
		return "", 0, err
	}
	if typ == mmdbTypePointer {
		if ptrBase == nil {
			return "", 0, errors.New("unexpected pointer")
		}
		s, _, err := readMMDBString(ptrBase, ptrBase, val, depth+1)
		return s, pos, err
	}
	if typ != mmdbTypeString {
		return "", 0, fmt.Errorf("expected string type, got %d", typ)
	}
	if pos+val > len(buf) {
		return "", 0, errors.New("truncated string payload")
	}
	return string(buf[pos : pos+val]), pos + val, nil
}

func readMMDBUint(buf, ptrBase []byte, offset int, depth int) (uint64, int, error) {
	if depth > mmdbMaxPtrDepth {
		return 0, 0, errors.New("pointer depth exceeded")
	}
	typ, val, pos, err := readMMDBHeader(buf, offset)
	if err != nil {
		return 0, 0, err
	}
	if typ == mmdbTypePointer {
		if ptrBase == nil {
			return 0, 0, errors.New("unexpected pointer")
		}
		v, _, err := readMMDBUint(ptrBase, ptrBase, val, depth+1)
		return v, pos, err
	}
	switch typ {
	case mmdbTypeUint16, mmdbTypeUint32, mmdbTypeUint64:
		if val > 8 || pos+val > len(buf) {
			return 0, 0, fmt.Errorf("invalid uint size %d", val)
		}
		var out uint64
		for i := 0; i < val; i++ {
			out = (out << 8) | uint64(buf[pos+i])
		}
		return out, pos + val, nil
	default:
		return 0, 0, fmt.Errorf("expected uint type, got %d", typ)
	}
}

func skipMMDBField(buf []byte, offset int, depth int) (int, error) {
	if depth > mmdbMaxPtrDepth*4 {
		return 0, errors.New("nesting depth exceeded")
	}
	typ, val, pos, err := readMMDBHeader(buf, offset)
	if err != nil {
		return 0, err
	}
	switch typ {
	case mmdbTypePointer, mmdbTypeBool, mmdbTypeEndMarker:
		// Pointer size already consumed by readMMDBHeader; bool and end marker have 0 payload bytes.
		return pos, nil
	case mmdbTypeString, mmdbTypeDouble, mmdbTypeBytes, mmdbTypeUint16,
		mmdbTypeUint32, mmdbTypeInt32, mmdbTypeUint64, mmdbTypeUint128, mmdbTypeFloat:
		if pos+val > len(buf) {
			return 0, errors.New("truncated scalar payload")
		}
		return pos + val, nil
	case mmdbTypeArray:
		for i := 0; i < val; i++ {
			pos, err = skipMMDBField(buf, pos, depth+1)
			if err != nil {
				return 0, err
			}
		}
		return pos, nil
	case mmdbTypeMap:
		for i := 0; i < val; i++ {
			pos, err = skipMMDBField(buf, pos, depth+1)
			if err != nil {
				return 0, err
			}
			pos, err = skipMMDBField(buf, pos, depth+1)
			if err != nil {
				return 0, err
			}
		}
		return pos, nil
	case mmdbTypeContainer:
		return pos, nil
	default:
		return 0, fmt.Errorf("unknown mmdb type %d", typ)
	}
}
