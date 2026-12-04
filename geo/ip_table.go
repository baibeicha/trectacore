package geo

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type ip4Range struct {
	start uint32
	end   uint32
}

type u128 struct {
	hi uint64
	lo uint64
}

var maxU128 = u128{hi: ^uint64(0), lo: ^uint64(0)}

type ip6Range struct {
	start u128
	end   u128
}

type ipCodeSet struct {
	v4      []ip4Range
	v6      []ip6Range
	inverse bool
}

type ipTable struct {
	byCode        map[string][]*ipCodeSet
	totalPrefixes int
}

func newIPTable() *ipTable {
	return &ipTable{
		byCode: make(map[string][]*ipCodeSet),
	}
}

type ipTableBuilder struct {
	entries       map[string][]*ipCodeSetBuilder
	totalPrefixes int
}

type ipCodeSetBuilder struct {
	v4      []ip4Range
	v6      []ip6Range
	inverse bool
}

func newIPTableBuilder() *ipTableBuilder {
	return &ipTableBuilder{
		entries: make(map[string][]*ipCodeSetBuilder),
	}
}

func (b *ipTableBuilder) getOrCreateSet(code string, inverse bool) *ipCodeSetBuilder {
	sets := b.entries[code]
	for _, s := range sets {
		if s.inverse == inverse {
			return s
		}
	}
	s := &ipCodeSetBuilder{inverse: inverse}
	b.entries[code] = append(sets, s)
	return s
}

func (b *ipTableBuilder) addPrefix(code string, inverse bool, pfx netip.Prefix) {
	if !pfx.IsValid() {
		return
	}
	addr := pfx.Addr()
	bits := pfx.Bits()
	if addr.Is4In6() && bits >= 96 {
		addr = addr.Unmap()
		bits -= 96
		pfx = netip.PrefixFrom(addr, bits)
	}
	pfx = pfx.Masked()
	addr = pfx.Addr()
	bits = pfx.Bits()

	set := b.getOrCreateSet(code, inverse)
	if addr.Is4() {
		raw := addr.As4()
		start := binary.BigEndian.Uint32(raw[:])
		var end uint32
		if bits == 0 {
			start = 0
			end = ^uint32(0)
		} else {
			hostMask := (^uint32(0)) >> bits
			end = start | hostMask
		}
		set.v4 = append(set.v4, ip4Range{start: start, end: end})
	} else {
		raw := addr.As16()
		start := u128{
			hi: binary.BigEndian.Uint64(raw[:8]),
			lo: binary.BigEndian.Uint64(raw[8:]),
		}
		var end u128
		switch {
		case bits == 0:
			start = u128{}
			end = maxU128
		case bits <= 64:
			hostMaskHi := (^uint64(0)) >> bits
			end = u128{
				hi: start.hi | hostMaskHi,
				lo: ^uint64(0),
			}
		default:
			hostMaskLo := (^uint64(0)) >> (bits - 64)
			end = u128{
				hi: start.hi,
				lo: start.lo | hostMaskLo,
			}
		}
		set.v6 = append(set.v6, ip6Range{start: start, end: end})
	}
	b.totalPrefixes++
}

func (b *ipTableBuilder) build() *ipTable {
	tbl := &ipTable{
		byCode:        make(map[string][]*ipCodeSet, len(b.entries)),
		totalPrefixes: b.totalPrefixes,
	}
	for code, builders := range b.entries {
		sets := make([]*ipCodeSet, len(builders))
		for i, sb := range builders {
			sets[i] = &ipCodeSet{
				v4:      mergeIP4Ranges(sb.v4),
				v6:      mergeIP6Ranges(sb.v6),
				inverse: sb.inverse,
			}
		}
		tbl.byCode[code] = sets
	}
	return tbl
}

func mergeIP4Ranges(in []ip4Range) []ip4Range {
	if len(in) <= 1 {
		return in
	}
	slices.SortFunc(in, func(a, b ip4Range) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		return cmp.Compare(a.end, b.end)
	})
	out := make([]ip4Range, 0, len(in))
	cur := in[0]
	for _, next := range in[1:] {
		if next.start <= cur.end || (cur.end < ^uint32(0) && next.start == cur.end+1) {
			if next.end > cur.end {
				cur.end = next.end
			}
			continue
		}
		out = append(out, cur)
		cur = next
	}
	out = append(out, cur)
	return out
}

func cmpU128(a, b u128) int {
	if a.hi != b.hi {
		return cmp.Compare(a.hi, b.hi)
	}
	return cmp.Compare(a.lo, b.lo)
}

func addOneU128(v u128) u128 {
	lo := v.lo + 1
	hi := v.hi
	if lo == 0 {
		hi++
	}
	return u128{hi: hi, lo: lo}
}

func mergeIP6Ranges(in []ip6Range) []ip6Range {
	if len(in) <= 1 {
		return in
	}
	slices.SortFunc(in, func(a, b ip6Range) int {
		if c := cmpU128(a.start, b.start); c != 0 {
			return c
		}
		return cmpU128(a.end, b.end)
	})
	out := make([]ip6Range, 0, len(in))
	cur := in[0]
	for _, next := range in[1:] {
		if cmpU128(next.start, cur.end) <= 0 || (cur.end != maxU128 && next.start == addOneU128(cur.end)) {
			if cmpU128(next.end, cur.end) > 0 {
				cur.end = next.end
			}
			continue
		}
		out = append(out, cur)
		cur = next
	}
	out = append(out, cur)
	return out
}

func (t *ipTable) match(code string, ip netip.Addr) bool {
	if t == nil {
		return false
	}
	return matchCodeSets(t.byCode[code], ip, true)
}

func (t *ipTable) matchedCodes(ip netip.Addr) []string {
	if t == nil || !ip.IsValid() {
		return nil
	}
	var out []string
	for code, sets := range t.byCode {
		if matchCodeSets(sets, ip, false) {
			out = append(out, code)
		}
	}
	return out
}

func matchCodeSets(sets []*ipCodeSet, ip netip.Addr, includeInverse bool) bool {
	if len(sets) == 0 {
		return false
	}
	var (
		hasV4 bool
		v4    uint32
		v6    u128
	)
	if ip.Is4() {
		raw := ip.As4()
		v4 = binary.BigEndian.Uint32(raw[:])
		hasV4 = true
	} else {
		raw := ip.As16()
		v6 = u128{
			hi: binary.BigEndian.Uint64(raw[:8]),
			lo: binary.BigEndian.Uint64(raw[8:]),
		}
	}
	for _, s := range sets {
		if s.inverse && !includeInverse {
			continue
		}
		var hit bool
		if hasV4 {
			hit = containsIP4(s.v4, v4)
		} else {
			hit = containsIP6(s.v6, v6)
		}
		if s.inverse {
			hit = !hit
		}
		if hit {
			return true
		}
	}
	return false
}

func containsIP4(ranges []ip4Range, ip uint32) bool {
	lo, hi := 0, len(ranges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if ranges[mid].start <= ip {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	idx := lo - 1
	return idx >= 0 && ip <= ranges[idx].end
}

func containsIP6(ranges []ip6Range, ip u128) bool {
	lo, hi := 0, len(ranges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if cmpU128(ranges[mid].start, ip) <= 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	idx := lo - 1
	return idx >= 0 && cmpU128(ip, ranges[idx].end) <= 0
}

func loadGeoIPDir(dir string) (*ipTable, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("geo: read geoip dir %q: %w", dir, err)
	}
	b := newIPTableBuilder()
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))
		switch ext {
		case ".cidr", ".txt", ".list", ".conf", "":
		default:
			continue
		}
		fullPath := filepath.Join(dir, name)
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, fmt.Errorf("geo: read geoip file %q: %w", fullPath, err)
		}
		defaultCode := defaultCodeFromPath(name)
		if err := parseGeoIPTextInto(b, data, defaultCode); err != nil {
			return nil, fmt.Errorf("geo: parse geoip file %q: %w", fullPath, err)
		}
	}
	return b.build(), nil
}

func loadGeoIPTextBytes(data []byte, defaultCode string) (*ipTable, error) {
	b := newIPTableBuilder()
	if err := parseGeoIPTextInto(b, data, defaultCode); err != nil {
		return nil, err
	}
	return b.build(), nil
}

func parseGeoIPTextInto(b *ipTableBuilder, data []byte, defaultCode string) error {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := stripLineComment(scanner.Text())
		if line == "" {
			continue
		}

		// Try bare CIDR or bare IP first so IPv6 addresses containing ':' are unambiguous.
		if pfx, ok := parsePrefixOrAddr(line); ok {
			if defaultCode == "" {
				return fmt.Errorf("line %d: missing country code for %q", lineNo, line)
			}
			b.addPrefix(defaultCode, false, pfx)
			continue
		}

		code, rest, hasColon := strings.Cut(line, ":")
		if !hasColon {
			return fmt.Errorf("line %d: invalid CIDR entry %q", lineNo, line)
		}
		code = normalizeCode(code)
		rest = strings.TrimSpace(rest)
		if code == "" {
			return fmt.Errorf("line %d: empty country code in %q", lineNo, line)
		}
		pfx, ok := parsePrefixOrAddr(rest)
		if !ok {
			return fmt.Errorf("line %d: invalid CIDR %q", lineNo, rest)
		}
		b.addPrefix(code, false, pfx)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return nil
}

func parsePrefixOrAddr(s string) (netip.Prefix, bool) {
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx, true
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}

func stripLineComment(line string) string {
	if idx := strings.IndexByte(line, '#'); idx >= 0 {
		line = line[:idx]
	}
	if idx := strings.Index(line, "//"); idx >= 0 {
		line = line[:idx]
	}
	return strings.TrimSpace(line)
}
