package tun

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/baibeicha/trectacore/dns"
)

const (
	defaultFakeIPPrefix   = "198.18.0.0/15"
	defaultFakeIPCapacity = 65536
	defaultFakeIPTTL      = 60

	dnsHeaderLen = 12
	dnsTypeA     = 1
	dnsTypeAAAA  = 28
	dnsClassIN   = 1

	dnsRcodeNoError  = 0
	dnsRcodeFormErr  = 1
	dnsRcodeServFail = 2
	dnsRcodeNXDomain = 3
)

var (
	// ErrInvalidFakeIPPrefix is returned when the configured Fake-IP prefix is not a usable IPv4 CIDR.
	ErrInvalidFakeIPPrefix = errors.New("tun: invalid fake-ip IPv4 prefix")
	// ErrInvalidDomain is returned when an empty or invalid domain is passed to Allocate.
	ErrInvalidDomain = errors.New("tun: invalid domain")
	// ErrInvalidDNSQuery is returned when a DNS query packet is malformed.
	ErrInvalidDNSQuery = errors.New("tun: malformed DNS query")
)

// FakeIPConfig configures a FakeIPPool.
type FakeIPConfig struct {
	// Prefix is the IPv4 CIDR range used for Fake-IP allocation (defaults to 198.18.0.0/15).
	Prefix netip.Prefix
	// Capacity is the maximum number of domain<->IP mappings retained in the LRU cache.
	Capacity int
	// TTL is the DNS response TTL in seconds (defaults to 60).
	TTL uint32
	// BypassDomains lists domains or domain suffixes that bypass Fake-IP synthesis
	// and are forwarded to the fallback dns.Resolver.
	BypassDomains []string
	// Reserved lists IPv4 addresses (such as the TUN DNS server address) that
	// must never be allocated to domains.
	Reserved []netip.Addr
}

type fakeIPEntry struct {
	expires time.Time
	domain  string
	ip      netip.Addr
}

// FakeIPPool is a thread-safe bidirectional LRU allocator mapping domains to
// synthetic IPv4 addresses and back.
type FakeIPPool struct {
	now           func() time.Time
	prefix        netip.Prefix
	baseAddr      uint32
	minOffset     uint32
	maxOffset     uint32
	capacity      int
	ttl           uint32
	bypassDomains []string
	reserved      map[netip.Addr]struct{}

	mu         sync.Mutex
	lru        *list.List
	byDomain   map[string]*list.Element
	byIP       map[netip.Addr]*list.Element
	nextOffset uint32
}

// NewFakeIPPool creates a FakeIPPool from cfg.
func NewFakeIPPool(cfg FakeIPConfig) (*FakeIPPool, error) {
	prefix := cfg.Prefix
	if !prefix.IsValid() {
		prefix = netip.MustParsePrefix(defaultFakeIPPrefix)
	}
	prefix = prefix.Masked()
	if !prefix.Addr().Is4() || prefix.Bits() > 30 {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFakeIPPrefix, prefix)
	}

	hostBits := 32 - prefix.Bits()
	totalAddrs := uint64(1) << hostBits
	// Reserve network address (.0), gateway address (.1), and broadcast address (last).
	minOffset := uint32(2)
	maxOffset := uint32(totalAddrs - 2)
	if totalAddrs <= 4 {
		minOffset = 1
		maxOffset = uint32(totalAddrs - 2)
	}
	usable := int(maxOffset - minOffset + 1)
	if usable <= 0 {
		return nil, fmt.Errorf("%w: %v has no usable host addresses", ErrInvalidFakeIPPrefix, prefix)
	}

	capacity := cfg.Capacity
	if capacity <= 0 {
		capacity = defaultFakeIPCapacity
	}
	if capacity > usable {
		capacity = usable
	}

	ttl := cfg.TTL
	if ttl == 0 {
		ttl = defaultFakeIPTTL
	}

	bypass := make([]string, 0, len(cfg.BypassDomains))
	for _, d := range cfg.BypassDomains {
		norm := normalizeDomain(d)
		if norm != "" {
			bypass = append(bypass, norm)
		}
	}

	b4 := prefix.Addr().As4()
	baseAddr := binary.BigEndian.Uint32(b4[:])

	var reserved map[netip.Addr]struct{}
	if len(cfg.Reserved) > 0 {
		reserved = make(map[netip.Addr]struct{}, len(cfg.Reserved))
		for _, r := range cfg.Reserved {
			r = r.Unmap()
			if r.IsValid() {
				reserved[r] = struct{}{}
			}
		}
	}

	return &FakeIPPool{now: time.Now,
		prefix:        prefix,
		baseAddr:      baseAddr,
		minOffset:     minOffset,
		maxOffset:     maxOffset,
		capacity:      capacity,
		ttl:           ttl,
		bypassDomains: bypass,
		reserved:      reserved,
		lru:           list.New(),
		byDomain:      make(map[string]*list.Element, capacity),
		byIP:          make(map[netip.Addr]*list.Element, capacity),
		nextOffset:    minOffset,
	}, nil
}

// Prefix returns the IPv4 CIDR managed by this pool.
func (p *FakeIPPool) Prefix() netip.Prefix {
	return p.prefix
}

// Contains reports whether ip falls within the pool's Fake-IP CIDR.
func (p *FakeIPPool) Contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && p.prefix.Contains(ip)
}

// LookupDomain returns the domain currently mapped to ip, updating its LRU recency.
func (p *FakeIPPool) LookupDomain(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	if !ip.Is4() {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	elem, ok := p.byIP[ip]
	if !ok {
		return "", false
	}
	p.lru.MoveToFront(elem)
	return elem.Value.(*fakeIPEntry).domain, true
}

// Allocate returns the Fake-IPv4 address for domain, allocating a new one or
// evicting the least-recently-used expired entry if the pool is at capacity.
func (p *FakeIPPool) Allocate(domain string) (netip.Addr, error) {
	norm := normalizeDomain(domain)
	if norm == "" {
		return netip.Addr{}, ErrInvalidDomain
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	expires := p.now().Add(time.Duration(p.ttl) * time.Second)
	if elem, ok := p.byDomain[norm]; ok {
		elem.Value.(*fakeIPEntry).expires = expires
		p.lru.MoveToFront(elem)
		return elem.Value.(*fakeIPEntry).ip, nil
	}

	var ip netip.Addr
	if p.lru.Len() < p.capacity {
		if candidate, ok := p.findFreeIP(); ok {
			ip = candidate
		}
	}
	if !ip.IsValid() {
		oldest := p.lru.Back()
		for oldest != nil && p.now().Before(oldest.Value.(*fakeIPEntry).expires) {
			oldest = oldest.Prev()
		}
		if oldest == nil {
			return netip.Addr{}, errors.New("tun: fake-ip pool exhausted")
		}
		evicted := oldest.Value.(*fakeIPEntry)
		delete(p.byDomain, evicted.domain)
		delete(p.byIP, evicted.ip)
		p.lru.Remove(oldest)
		ip = evicted.ip
	}

	entry := &fakeIPEntry{domain: norm, ip: ip, expires: expires}
	elem := p.lru.PushFront(entry)
	p.byDomain[norm] = elem
	p.byIP[ip] = elem
	return ip, nil
}

func (p *FakeIPPool) findFreeIP() (netip.Addr, bool) {
	span := p.maxOffset - p.minOffset + 1
	for i := uint32(0); i < span; i++ {
		off := p.nextOffset
		p.nextOffset++
		if p.nextOffset > p.maxOffset {
			p.nextOffset = p.minOffset
		}
		ip := uint32ToAddr(p.baseAddr + off)
		if _, skip := p.reserved[ip]; skip {
			continue
		}
		if _, used := p.byIP[ip]; !used {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// IsBypassed reports whether domain matches any configured BypassDomains entry.
func (p *FakeIPPool) IsBypassed(domain string) bool {
	norm := normalizeDomain(domain)
	if norm == "" {
		return false
	}
	for _, suffix := range p.bypassDomains {
		if norm == suffix || strings.HasSuffix(norm, "."+suffix) {
			return true
		}
	}
	return false
}

// HandleDNSQuery parses a raw DNS wire-format query and returns a wire-format response.
// For IN A queries not matching BypassDomains, it synthesizes a Fake-IP A record.
// Bypassed domains are forwarded to fallback.
func (p *FakeIPPool) HandleDNSQuery(ctx context.Context, query []byte, fallback dns.Resolver) ([]byte, error) {
	if len(query) < dnsHeaderLen {
		return nil, ErrInvalidDNSQuery
	}

	id := binary.BigEndian.Uint16(query[0:2])
	reqFlags := binary.BigEndian.Uint16(query[2:4])
	qdCount := binary.BigEndian.Uint16(query[4:6])
	if qdCount == 0 {
		return buildDNSResponse(id, reqFlags, dnsRcodeFormErr, nil, nil, 0), nil
	}

	domain, qEnd, err := parseDNSName(query, dnsHeaderLen)
	if err != nil || qEnd+4 > len(query) {
		return buildDNSResponse(id, reqFlags, dnsRcodeFormErr, nil, nil, 0), nil
	}

	qType := binary.BigEndian.Uint16(query[qEnd : qEnd+2])
	qClass := binary.BigEndian.Uint16(query[qEnd+2 : qEnd+4])
	question := query[dnsHeaderLen : qEnd+4]

	if qClass != dnsClassIN {
		return buildDNSResponse(id, reqFlags, dnsRcodeNoError, question, nil, p.ttl), nil
	}

	if p.IsBypassed(domain) {
		if fallback == nil {
			return buildDNSResponse(id, reqFlags, dnsRcodeServFail, question, nil, p.ttl), nil
		}
		network := "ip4"
		if qType == dnsTypeAAAA {
			network = "ip6"
		} else if qType != dnsTypeA {
			return buildDNSResponse(id, reqFlags, dnsRcodeNoError, question, nil, p.ttl), nil
		}

		addrs, err := fallback.LookupIP(ctx, network, domain)
		if err != nil {
			rcode := dnsRcodeServFail
			if errors.Is(err, dns.ErrNameNotFound) {
				rcode = dnsRcodeNXDomain
			}
			return buildDNSResponse(id, reqFlags, uint16(rcode), question, nil, p.ttl), nil
		}
		var filtered []netip.Addr
		for _, a := range addrs {
			a = a.Unmap()
			if (qType == dnsTypeA && a.Is4()) || (qType == dnsTypeAAAA && a.Is6()) {
				filtered = append(filtered, a)
			}
		}
		return buildDNSResponse(id, reqFlags, dnsRcodeNoError, question, filtered, p.ttl), nil
	}

	// Non-bypassed domain: synthesize Fake-IP for A queries, NODATA for others (e.g. AAAA).
	if qType != dnsTypeA {
		return buildDNSResponse(id, reqFlags, dnsRcodeNoError, question, nil, p.ttl), nil
	}

	ip, err := p.Allocate(domain)
	if err != nil {
		return buildDNSResponse(id, reqFlags, dnsRcodeServFail, question, nil, p.ttl), nil
	}
	var one [1]netip.Addr
	one[0] = ip
	return buildDNSResponse(id, reqFlags, dnsRcodeNoError, question, one[:], p.ttl), nil
}

func buildDNSResponse(id, reqFlags, rcode uint16, question []byte, addrs []netip.Addr, ttl uint32) []byte {
	// QR=1 (0x8000), preserve OPCODE (0x7800) and RD (0x0100), RA=1 (0x0080).
	respFlags := uint16(0x8080) | (reqFlags & 0x7900) | (rcode & 0x000F)

	qdCount := uint16(0)
	if len(question) > 0 {
		qdCount = 1
	}

	ansCount := uint16(len(addrs))
	resp := make([]byte, dnsHeaderLen, dnsHeaderLen+len(question)+len(addrs)*28)
	binary.BigEndian.PutUint16(resp[0:2], id)
	binary.BigEndian.PutUint16(resp[2:4], respFlags)
	binary.BigEndian.PutUint16(resp[4:6], qdCount)
	binary.BigEndian.PutUint16(resp[6:8], ansCount)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	resp = append(resp, question...)
	for _, a := range addrs {
		a = a.Unmap()
		if a.Is4() {
			b4 := a.As4()
			resp = append(resp,
				0xC0, 0x0C, // Pointer to QNAME at offset 12
				0x00, byte(dnsTypeA),
				0x00, byte(dnsClassIN),
			)
			resp = binary.BigEndian.AppendUint32(resp, ttl)
			resp = append(resp, 0x00, 0x04)
			resp = append(resp, b4[:]...)
		} else if a.Is6() {
			b16 := a.As16()
			resp = append(resp,
				0xC0, 0x0C,
				0x00, byte(dnsTypeAAAA),
				0x00, byte(dnsClassIN),
			)
			resp = binary.BigEndian.AppendUint32(resp, ttl)
			resp = append(resp, 0x00, 0x10)
			resp = append(resp, b16[:]...)
		}
	}
	return resp
}

func parseDNSName(msg []byte, offset int) (string, int, error) {
	var stack [256]byte
	out := stack[:0]
	cur := offset
	endOffset := -1
	jumps := 0

	for {
		if cur >= len(msg) {
			return "", 0, ErrInvalidDNSQuery
		}
		length := int(msg[cur])
		if length == 0 {
			if endOffset == -1 {
				endOffset = cur + 1
			}
			break
		}
		if length&0xC0 == 0xC0 {
			if cur+1 >= len(msg) {
				return "", 0, ErrInvalidDNSQuery
			}
			if endOffset == -1 {
				endOffset = cur + 2
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			cur = ptr
			jumps++
			if jumps > 32 {
				return "", 0, ErrInvalidDNSQuery
			}
			continue
		}
		if length > 63 || cur+1+length > len(msg) {
			return "", 0, ErrInvalidDNSQuery
		}
		if len(out) > 0 {
			out = append(out, '.')
		}
		if len(out)+length > 1024 {
			return "", 0, ErrInvalidDNSQuery
		}
		for _, c := range msg[cur+1 : cur+1+length] {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
		}
		cur += 1 + length
	}
	return string(out), endOffset, nil
}

func normalizeDomain(d string) string {
	d = strings.TrimSpace(d)
	d = strings.TrimSuffix(d, ".")
	return strings.ToLower(d)
}

func uint32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
