package geo

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestBuiltinGeoIPPrivateAndLAN(t *testing.T) {
	db, err := Load(Options{})
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}

	privateIPs := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.100",
		"100.64.0.1",
		"100.127.255.254",
		"169.254.10.20",
		"224.0.0.251",
		"0.0.0.0",
		"::1",
		"::",
		"fc00::1",
		"fd12:3456:789a::1",
		"fe80::1",
		"ff02::1",
		"::ffff:192.168.1.1",
		"::ffff:100.64.1.1",
	}
	for _, raw := range privateIPs {
		addr := netip.MustParseAddr(raw)
		if !db.MatchGeoIP("private", addr) {
			t.Errorf("expected %s to match geoip:private", raw)
		}
		if !db.MatchGeoIP("LAN", addr) {
			t.Errorf("expected %s to match geoip:LAN", raw)
		}
	}

	publicIPs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"9.9.9.9",
		"100.63.255.255",
		"100.128.0.1",
		"172.15.255.255",
		"172.32.0.1",
		"178.124.128.1",
		"2001:4860:4860::8888",
		"::ffff:8.8.8.8",
	}
	for _, raw := range publicIPs {
		addr := netip.MustParseAddr(raw)
		if db.MatchGeoIP("private", addr) {
			t.Errorf("expected public IP %s NOT to match geoip:private", raw)
		}
	}

	if db.MatchGeoIP("private", netip.Addr{}) {
		t.Error("invalid Addr must not match")
	}

	st := db.Stats()
	if !st.BuiltinFallback || st.GeoIPCodes != 2 || st.GeoIPPrefixes == 0 {
		t.Fatalf("unexpected default GeoIP stats: %+v", st)
	}

	disabledDB, err := Load(Options{DisableBuiltinFallback: true})
	if err != nil {
		t.Fatalf("Load disabled: %v", err)
	}
	if disabledDB.MatchGeoIP("private", netip.MustParseAddr("127.0.0.1")) {
		t.Error("expected private NOT to match when DisableBuiltinFallback=true")
	}
	if s := disabledDB.Stats(); s.GeoIPCodes != 0 || s.GeoSiteCategories != 0 {
		t.Fatalf("expected zero stats with DisableBuiltinFallback=true, got %+v", s)
	}
}

func TestBuiltinGeoSiteStarterCategories(t *testing.T) {
	db, err := Load(Options{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	matches := []struct {
		cat  string
		host string
		want bool
	}{
		{"by", "tut.by", true},
		{"by", "API.NBRB.BY.", true},
		{"by", "example.com", false},
		{"ru", "yandex.ru", true},
		{"ru", "vk.com", true},
		{"ru", "sub.habr.com", true},
		{"ru", "notru.org", false},
		{"private", "localhost", true},
		{"private", "nas.local", true},
		{"private", "app.internal", true},
		{"youtube", "youtube.com", true},
		{"youtube", "www.youtube.com", true},
		{"youtube", "r1---sn-abc.googlevideo.com", true},
		{"youtube", "youtu.be", true},
		{"youtube", "notyoutube.com", false},
		{"youtube", "youtube.com.evil.org", false},
		{"github", "github.com", true},
		{"github", "raw.githubusercontent.com", true},
		{"github", "ghcr.io", true},
		{"telegram", "t.me", true},
		{"telegram", "web.telegram.org", true},
		{"openai", "api.openai.com", true},
		{"openai", "chatgpt.com", true},
		{"ai", "claude.ai", true},
		{"ai", "api.anthropic.com", true},
		{"ai", "huggingface.co", true},
		{"ads", "pagead2.googlesyndication.com", true},
		{"category-ads-all", "aax.amazon-adsystem.com", true},
		{"minecraft", "launchermeta.mojang.com", true},
		{"minecraft", "api.modrinth.com", true},
		{"opencode", "opencode.ai", true},
		{"opencode", "models.dev", true},
	}

	for _, tc := range matches {
		if got := db.MatchGeoSite(tc.cat, tc.host); got != tc.want {
			t.Errorf("MatchGeoSite(%q, %q) = %v, want %v", tc.cat, tc.host, got, tc.want)
		}
	}

	st := db.Stats()
	if st.GeoSiteCategories != 12 || st.GeoSiteRules == 0 {
		t.Fatalf("expected 12 built-in GeoSite categories, got %+v", st)
	}
}

func TestMMDBBinaryReaderIPv4AndIPv6AndPointerCompression(t *testing.T) {
	for _, recSize := range []uint16{24, 28, 32} {
		t.Run(
			map[uint16]string{24: "24bit", 28: "28bit", 32: "32bit"}[recSize],
			func(t *testing.T) {
				mmdbBytes := buildSyntheticMMDB(t, recSize)
				path := filepath.Join(t.TempDir(), "test.mmdb")
				if err := os.WriteFile(path, mmdbBytes, 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}

				db, err := Load(Options{
					GeoIPPath:              path,
					DisableBuiltinFallback: true,
				})
				if err != nil {
					t.Fatalf("Load MMDB: %v", err)
				}

				// 178.124.128.1 (178.124.0.0/16) -> country.iso_code = "BY" (pointer-compressed)
				if !db.MatchGeoIP("BY", netip.MustParseAddr("178.124.128.1")) {
					t.Error("expected 178.124.128.1 -> BY")
				}
				// IPv4-mapped IPv6 for 178.124.128.1 -> BY
				if !db.MatchGeoIP("by", netip.MustParseAddr("::ffff:178.124.128.1")) {
					t.Error("expected ::ffff:178.124.128.1 -> by")
				}
				// 198.51.100.5 (198.51.100.0/24 under ::ffff:0:0/96) -> registered_country.iso_code = "US"
				if !db.MatchGeoIP("US", netip.MustParseAddr("198.51.100.5")) {
					t.Error("expected 198.51.100.5 (in ::ffff:0:0/96) -> US")
				}
				if !db.MatchGeoIP("US", netip.MustParseAddr("::ffff:198.51.100.5")) {
					t.Error("expected ::ffff:198.51.100.5 -> US")
				}
				// 2001:db8::42 (2001:db8::/32) -> flat string record "RU"
				if !db.MatchGeoIP("RU", netip.MustParseAddr("2001:db8::42")) {
					t.Error("expected 2001:db8::42 -> RU")
				}
				// Unmapped public IP 8.8.8.8 -> should not match BY/RU/US
				for _, c := range []string{"BY", "RU", "US"} {
					if db.MatchGeoIP(c, netip.MustParseAddr("8.8.8.8")) {
						t.Errorf("expected 8.8.8.8 not to match %s", c)
					}
				}

				st := db.Stats()
				if st.GeoIPFormat != "mmdb" || st.GeoIPCodes != 3 || st.GeoIPPrefixes != 3 {
					t.Fatalf("unexpected MMDB stats: %+v", st)
				}
			},
		)
	}
}

func TestGeoIPDatProtobufDecoder(t *testing.T) {
	// Build synthetic GeoIPList protobuf payload:
	// - BY: 178.124.0.0/16, 2a02:2208::/32
	// - RU: 5.255.255.0/24
	// - NON_PRIVATE: 10.0.0.0/8 (inverse_match = true)
	payload := encodeGeoIPList(
		protoGeoIP{
			code: "BY",
			cidrs: []netip.Prefix{
				netip.MustParsePrefix("178.124.0.0/16"),
				netip.MustParsePrefix("2a02:2208::/32"),
			},
		},
		protoGeoIP{
			code:  "RU",
			cidrs: []netip.Prefix{netip.MustParsePrefix("5.255.255.0/24")},
		},
		protoGeoIP{
			code:    "NON_PRIVATE",
			cidrs:   []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			inverse: true,
		},
	)

	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	db, err := Load(Options{GeoIPPath: path})
	if err != nil {
		t.Fatalf("Load geoip.dat: %v", err)
	}

	if !db.MatchGeoIP("by", netip.MustParseAddr("178.124.55.1")) {
		t.Error("expected 178.124.55.1 -> by")
	}
	if !db.MatchGeoIP("BY", netip.MustParseAddr("::ffff:178.124.55.1")) {
		t.Error("expected ::ffff:178.124.55.1 -> BY")
	}
	if !db.MatchGeoIP("by", netip.MustParseAddr("2a02:2208::1234")) {
		t.Error("expected 2a02:2208::1234 -> by")
	}
	if !db.MatchGeoIP("ru", netip.MustParseAddr("5.255.255.70")) {
		t.Error("expected 5.255.255.70 -> ru")
	}
	if db.MatchGeoIP("ru", netip.MustParseAddr("5.255.254.70")) {
		t.Error("expected 5.255.254.70 not to match ru")
	}

	// inverse_match tests
	if db.MatchGeoIP("non_private", netip.MustParseAddr("10.1.2.3")) {
		t.Error("expected 10.1.2.3 NOT to match inverse NON_PRIVATE")
	}
	if !db.MatchGeoIP("non_private", netip.MustParseAddr("1.1.1.1")) {
		t.Error("expected 1.1.1.1 to match inverse NON_PRIVATE")
	}

	// Builtin private fallback must still work alongside geoip.dat
	if !db.MatchGeoIP("private", netip.MustParseAddr("192.168.1.10")) {
		t.Error("expected built-in private fallback to remain active")
	}

	st := db.Stats()
	if st.GeoIPFormat != "dat" || st.GeoIPCodes < 5 || st.GeoIPPrefixes < 4 {
		t.Fatalf("unexpected geoip.dat stats: %+v", st)
	}
}

func TestGeoSiteDatProtobufDecoder(t *testing.T) {
	payload := encodeGeoSiteList(
		protoGeoSite{
			code: "GOOGLE",
			domains: []protoDomain{
				{typ: domainTypeRoot, value: "google.com"},
				{typ: domainTypeFull, value: "dl.google.com", attrs: []string{"cn"}},
				{typ: domainTypeRoot, value: "google.cn", attrs: []string{"cn"}},
				{typ: domainTypePlain, value: "gstatic", attrs: []string{"cn", "static"}},
				{typ: domainTypeRegex, value: `^mt[0-9]+\.googleapis\.com$`},
			},
		},
		protoGeoSite{
			code: "GEOLOCATION-!CN",
			domains: []protoDomain{
				{typ: domainTypeRoot, value: "github.com"},
				{typ: domainTypeFull, value: "exact.example.org"},
			},
		},
	)

	path := filepath.Join(t.TempDir(), "geosite.dat")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	db, err := Load(Options{
		GeoSitePath:            path,
		DisableBuiltinFallback: true,
	})
	if err != nil {
		t.Fatalf("Load geosite.dat: %v", err)
	}

	cases := []struct {
		cat  string
		host string
		want bool
	}{
		{"google", "mail.google.com", true},
		{"google", "dl.google.com", true},
		{"google", "mt3.googleapis.com", true},
		{"google", "mt.googleapis.com", false},
		{"google", "mygstatic.example.net", true},
		{"google@cn", "dl.google.com", true},
		{"google@cn", "sub.dl.google.com", false}, // Full match only!
		{"google@cn", "maps.google.cn", true},
		{"google@cn", "cdn.gstatic.com", true},
		{"google@cn", "mail.google.com", false},
		{"google@static", "cdn.gstatic.com", true},
		{"google@!cn", "mail.google.com", true},
		{"google@!cn", "maps.google.cn", false},
		{"geolocation-!cn", "api.github.com", true},
		{"geolocation-!cn", "exact.example.org", true},
		{"geolocation-!cn", "sub.exact.example.org", false},
	}

	for _, tc := range cases {
		if got := db.MatchGeoSite(tc.cat, tc.host); got != tc.want {
			t.Errorf("MatchGeoSite(%q, %q) = %v, want %v", tc.cat, tc.host, got, tc.want)
		}
	}

	st := db.Stats()
	if st.GeoSiteFormat != "dat" || st.GeoSiteCategories != 2 || st.GeoSiteRules != 7 {
		t.Fatalf("unexpected geosite.dat stats: %+v", st)
	}
}

func TestPlainTextCIDRAndGeoSiteLoadersAndRace(t *testing.T) {
	dir := t.TempDir()
	ipDir := filepath.Join(dir, "geoip")
	siteDir := filepath.Join(dir, "geosite")
	if err := os.MkdirAll(ipDir, 0o755); err != nil {
		t.Fatalf("MkdirAll ipDir: %v", err)
	}
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		t.Fatalf("MkdirAll siteDir: %v", err)
	}

	// <CODE>.cidr file + inline country:CIDR + IPv6 + comments
	byCIDR := `
# Belarusian ranges
178.124.0.0/16
2a02:2208::/32 // IPv6 range
ru:5.255.255.0/24
ru:2a02:6b8::/32
`
	if err := os.WriteFile(filepath.Join(ipDir, "BY.cidr"), []byte(byCIDR), 0o600); err != nil {
		t.Fatalf("WriteFile BY.cidr: %v", err)
	}

	// Single-file text CIDR test too
	singleCIDRPath := filepath.Join(dir, "single.cidr")
	if err := os.WriteFile(singleCIDRPath, []byte("by:93.84.0.0/15\nru:77.88.0.0/18\n"), 0o600); err != nil {
		t.Fatalf("WriteFile single.cidr: %v", err)
	}

	// GeoSite directory with v2fly syntax + include
	mediaTxt := `
# Media domains
full:exact.video.test
regexp:^cdn[0-9]+\.media\.test$
domain:stream.test
keyword:hls-chunk
google.cn @cn
include:extra
`
	extraTxt := "included.test\n"
	if err := os.WriteFile(filepath.Join(siteDir, "media.txt"), []byte(mediaTxt), 0o600); err != nil {
		t.Fatalf("WriteFile media.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "extra"), []byte(extraTxt), 0o600); err != nil {
		t.Fatalf("WriteFile extra: %v", err)
	}

	db, err := Load(Options{
		GeoIPPath:   ipDir,
		GeoSitePath: siteDir,
	})
	if err != nil {
		t.Fatalf("Load dir DB: %v", err)
	}

	if !db.MatchGeoIP("by", netip.MustParseAddr("178.124.10.1")) {
		t.Error("expected 178.124.10.1 -> by")
	}
	if !db.MatchGeoIP("by", netip.MustParseAddr("2a02:2208::1")) {
		t.Error("expected 2a02:2208::1 -> by")
	}
	if !db.MatchGeoIP("ru", netip.MustParseAddr("2a02:6b8::1")) {
		t.Error("expected 2a02:6b8::1 -> ru")
	}

	if !db.MatchGeoSite("media", "exact.video.test") || db.MatchGeoSite("media", "sub.exact.video.test") {
		t.Error("unexpected full match behavior in text geosite")
	}
	if !db.MatchGeoSite("media", "cdn42.media.test") {
		t.Error("expected regexp match in text geosite")
	}
	if !db.MatchGeoSite("media", "edge.stream.test") {
		t.Error("expected domain match in text geosite")
	}
	if !db.MatchGeoSite("media", "us-hls-chunk.example.com") {
		t.Error("expected keyword match in text geosite")
	}
	if !db.MatchGeoSite("media@cn", "maps.google.cn") {
		t.Error("expected @cn attr match in text geosite")
	}
	if !db.MatchGeoSite("media", "sub.included.test") {
		t.Error("expected include:extra domain match in text geosite")
	}

	// Single-file text CIDR
	singleDB, err := Load(Options{GeoIPPath: singleCIDRPath, DisableBuiltinFallback: true})
	if err != nil {
		t.Fatalf("Load single.cidr: %v", err)
	}
	if !singleDB.MatchGeoIP("by", netip.MustParseAddr("93.84.1.1")) || !singleDB.MatchGeoIP("ru", netip.MustParseAddr("77.88.55.1")) {
		t.Error("expected single.cidr matches for by and ru")
	}

	// Concurrent reads under -race
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				_ = db.MatchGeoIP("by", netip.MustParseAddr("178.124.1.1"))
				_ = db.MatchGeoIP("private", netip.MustParseAddr("127.0.0.1"))
				_ = db.MatchGeoSite("media", "edge.stream.test")
				_ = db.MatchGeoSite("youtube", "www.youtube.com")
				_ = db.MatchedGeoIPCodes(netip.MustParseAddr("178.124.1.1"))
				_ = db.MatchedGeoSiteCategories("edge.stream.test")
				_ = db.Stats()
			}
		}()
	}
	wg.Wait()

	if got := db.MatchedGeoIPCodes(netip.MustParseAddr("178.124.10.1")); len(got) != 1 || got[0] != "by" {
		t.Fatalf("MatchedGeoIPCodes(178.124.10.1) = %v, want [by]", got)
	}
	if got := db.MatchedGeoIPCodes(netip.MustParseAddr("127.0.0.1")); len(got) != 1 || got[0] != "private" {
		t.Fatalf("MatchedGeoIPCodes(127.0.0.1) = %v, want [private]", got)
	}
	if got := db.MatchedGeoSiteCategories("edge.stream.test"); len(got) != 2 || got[0] != "media" || got[1] != "private" {
		t.Fatalf("MatchedGeoSiteCategories(edge.stream.test) = %v, want [media private]", got)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(Options{GeoIPPath: filepath.Join(t.TempDir(), "missing.dat")}); err == nil {
		t.Fatal("expected error for missing GeoIPPath")
	}
	if _, err := Load(Options{GeoSitePath: filepath.Join(t.TempDir(), "missing.dat")}); err == nil {
		t.Fatal("expected error for missing GeoSitePath")
	}
	badMMDB := filepath.Join(t.TempDir(), "bad.mmdb")
	if err := os.WriteFile(badMMDB, []byte("not an mmdb"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Load(Options{GeoIPPath: badMMDB}); err == nil {
		t.Fatal("expected error for corrupt .mmdb file")
	}
}

func BenchmarkMatchGeoIPAndGeoSite(b *testing.B) {
	db, err := Load(Options{})
	if err != nil {
		b.Fatalf("Load: %v", err)
	}
	priv := netip.MustParseAddr("192.168.10.20")
	pub := netip.MustParseAddr("8.8.8.8")

	b.Run("GeoIPBuiltinPrivate", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !db.MatchGeoIP("private", priv) {
				b.Fatal("expected match")
			}
			if db.MatchGeoIP("private", pub) {
				b.Fatal("unexpected match")
			}
		}
	})

	b.Run("GeoSiteRootDomain", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if !db.MatchGeoSite("youtube", "r1.sn-xyz.googlevideo.com") {
				b.Fatal("expected match")
			}
			if db.MatchGeoSite("youtube", "example.com") {
				b.Fatal("unexpected match")
			}
		}
	})
}

// --- Synthetic MMDB builder for tests ---

type mmdbTrieNode struct {
	children   [2]*mmdbTrieNode
	leafOffset int // -1 if internal or empty, >=0 if dataOffset
}

func newMMDBTrieNode() *mmdbTrieNode {
	return &mmdbTrieNode{leafOffset: -1}
}

func insertMMDBPrefix(root *mmdbTrieNode, bits []byte, prefixBits int, dataOffset int) {
	cur := root
	for i := 0; i < prefixBits; i++ {
		bit := (bits[i>>3] >> (7 - (i & 7))) & 1
		if cur.children[bit] == nil {
			cur.children[bit] = newMMDBTrieNode()
		}
		cur = cur.children[bit]
	}
	cur.leafOffset = dataOffset
}

func buildSyntheticMMDB(t *testing.T, recordSize uint16) []byte {
	t.Helper()

	// Build data section with pointer compression:
	// 1. Key strings stored once and referenced via pointers:
	//    keyCountryOff -> UTF-8 "country"
	//    keyISOCodeOff -> UTF-8 "iso_code"
	//    keyBYOff      -> UTF-8 "BY"
	var dataSec []byte
	keyCountryOff := len(dataSec)
	dataSec = append(dataSec, encodeMMDBString("country")...)
	keyISOCodeOff := len(dataSec)
	dataSec = append(dataSec, encodeMMDBString("iso_code")...)
	keyBYOff := len(dataSec)
	dataSec = append(dataSec, encodeMMDBString("BY")...)

	// Record 1 (BY): {"country": {"iso_code": ptr(BY)}} using pointers for keys & string
	recBYOff := len(dataSec)
	dataSec = append(dataSec, encodeMMDBMapHeader(1)...)
	dataSec = append(dataSec, encodeMMDBPointer(keyCountryOff)...)
	dataSec = append(dataSec, encodeMMDBMapHeader(1)...)
	dataSec = append(dataSec, encodeMMDBPointer(keyISOCodeOff)...)
	dataSec = append(dataSec, encodeMMDBPointer(keyBYOff)...)

	// Record 2 (US): {"registered_country": {"iso_code": "US"}}
	recUSOff := len(dataSec)
	dataSec = append(dataSec, encodeMMDBMapHeader(1)...)
	dataSec = append(dataSec, encodeMMDBString("registered_country")...)
	dataSec = append(dataSec, encodeMMDBMapHeader(1)...)
	dataSec = append(dataSec, encodeMMDBPointer(keyISOCodeOff)...)
	dataSec = append(dataSec, encodeMMDBString("US")...)

	// Record 3 (RU): flat string "RU"
	recRUOff := len(dataSec)
	dataSec = append(dataSec, encodeMMDBString("RU")...)

	// Build IPv6 radix trie:
	// - 178.124.0.0/16 mapped in ::/96 => ::178.124.0.0/112
	// - 198.51.100.0/24 mapped in ::ffff:0:0/96 => ::ffff:198.51.100.0/120
	// - 2001:db8::/32
	root := newMMDBTrieNode()

	var p1 [16]byte
	copy(p1[12:], []byte{178, 124, 0, 0})
	insertMMDBPrefix(root, p1[:], 112, recBYOff)

	var p2 [16]byte
	p2[10] = 0xff
	p2[11] = 0xff
	copy(p2[12:], []byte{198, 51, 100, 0})
	insertMMDBPrefix(root, p2[:], 120, recUSOff)

	p3 := netip.MustParseAddr("2001:db8::").As16()
	insertMMDBPrefix(root, p3[:], 32, recRUOff)

	// Number all internal nodes in BFS/DFS order.
	var nodes []*mmdbTrieNode
	nodeID := make(map[*mmdbTrieNode]uint32)
	var assign func(n *mmdbTrieNode)
	assign = func(n *mmdbTrieNode) {
		nodeID[n] = uint32(len(nodes))
		nodes = append(nodes, n)
		for b := 0; b < 2; b++ {
			if c := n.children[b]; c != nil && c.leafOffset < 0 {
				assign(c)
			}
		}
	}
	assign(root)

	nodeCount := uint32(len(nodes))
	nodeBytes := int(recordSize) / 4
	tree := make([]byte, int(nodeCount)*nodeBytes)

	encodeChild := func(c *mmdbTrieNode) uint32 {
		if c == nil {
			return nodeCount
		}
		if c.leafOffset >= 0 {
			return nodeCount + mmdbSeparatorBytes + uint32(c.leafOffset)
		}
		return nodeID[c]
	}

	for i, n := range nodes {
		left := encodeChild(n.children[0])
		right := encodeChild(n.children[1])
		off := i * nodeBytes
		switch recordSize {
		case 24:
			tree[off+0] = byte(left >> 16)
			tree[off+1] = byte(left >> 8)
			tree[off+2] = byte(left)
			tree[off+3] = byte(right >> 16)
			tree[off+4] = byte(right >> 8)
			tree[off+5] = byte(right)
		case 28:
			tree[off+0] = byte(left >> 16)
			tree[off+1] = byte(left >> 8)
			tree[off+2] = byte(left)
			tree[off+3] = byte(((left >> 20) & 0xf0) | ((right >> 24) & 0x0f))
			tree[off+4] = byte(right >> 16)
			tree[off+5] = byte(right >> 8)
			tree[off+6] = byte(right)
		case 32:
			binary.BigEndian.PutUint32(tree[off:off+4], left)
			binary.BigEndian.PutUint32(tree[off+4:off+8], right)
		}
	}

	// Metadata map
	var meta []byte
	meta = append(meta, encodeMMDBMapHeader(3)...)
	meta = append(meta, encodeMMDBString("node_count")...)
	meta = append(meta, encodeMMDBUint32(nodeCount)...)
	meta = append(meta, encodeMMDBString("record_size")...)
	meta = append(meta, encodeMMDBUint16(recordSize)...)
	meta = append(meta, encodeMMDBString("ip_version")...)
	meta = append(meta, encodeMMDBUint16(6)...)

	var out []byte
	out = append(out, tree...)
	out = append(out, make([]byte, mmdbSeparatorBytes)...)
	out = append(out, dataSec...)
	out = append(out, mmdbMetadataMarker...)
	out = append(out, meta...)
	return out
}

func encodeMMDBHeader(typ, size int) []byte {
	var b []byte
	if typ >= 8 {
		// Extended type: top 3 bits = 0
		if size < 29 {
			b = append(b, byte(size), byte(typ-7))
		}
		return b
	}
	b = append(b, byte((typ<<5)|size))
	return b
}

func encodeMMDBString(s string) []byte {
	if len(s) >= 29 {
		panic("test helper supports strings < 29 bytes")
	}
	out := encodeMMDBHeader(mmdbTypeString, len(s))
	return append(out, s...)
}

func encodeMMDBMapHeader(count int) []byte {
	return encodeMMDBHeader(mmdbTypeMap, count)
}

func encodeMMDBPointer(offset int) []byte {
	if offset < 2048 {
		return []byte{
			byte((mmdbTypePointer << 5) | ((offset >> 8) & 0x07)),
			byte(offset),
		}
	}
	adj := offset - 2048
	return []byte{
		byte((mmdbTypePointer << 5) | (1 << 3) | ((adj >> 16) & 0x07)),
		byte(adj >> 8),
		byte(adj),
	}
}

func encodeMMDBUint32(v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	i := 0
	for i < 4 && buf[i] == 0 {
		i++
	}
	out := encodeMMDBHeader(mmdbTypeUint32, 4-i)
	return append(out, buf[i:]...)
}

func encodeMMDBUint16(v uint16) []byte {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	i := 0
	for i < 2 && buf[i] == 0 {
		i++
	}
	out := encodeMMDBHeader(mmdbTypeUint16, 2-i)
	return append(out, buf[i:]...)
}

// --- Synthetic protobuf builders for geoip.dat / geosite.dat tests ---

type protoGeoIP struct {
	code    string
	cidrs   []netip.Prefix
	inverse bool
}

type protoDomain struct {
	typ   domainRuleType
	value string
	attrs []string
}

type protoGeoSite struct {
	code    string
	domains []protoDomain
}

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendProtoBytes(b []byte, field uint64, val []byte) []byte {
	b = appendVarint(b, (field<<3)|wireBytes)
	b = appendVarint(b, uint64(len(val)))
	return append(b, val...)
}

func appendProtoVarint(b []byte, field uint64, val uint64) []byte {
	b = appendVarint(b, (field<<3)|wireVarint)
	return appendVarint(b, val)
}

func encodeGeoIPList(entries ...protoGeoIP) []byte {
	var list []byte
	for _, e := range entries {
		var msg []byte
		msg = appendProtoBytes(msg, 1, []byte(e.code))
		for _, pfx := range e.cidrs {
			var cm []byte
			addr := pfx.Addr()
			if addr.Is4() {
				a := addr.As4()
				cm = appendProtoBytes(cm, 1, a[:])
			} else {
				a := addr.As16()
				cm = appendProtoBytes(cm, 1, a[:])
			}
			cm = appendProtoVarint(cm, 2, uint64(pfx.Bits()))
			msg = appendProtoBytes(msg, 2, cm)
		}
		if e.inverse {
			msg = appendProtoVarint(msg, 3, 1)
		}
		list = appendProtoBytes(list, 1, msg)
	}
	return list
}

func encodeGeoSiteList(entries ...protoGeoSite) []byte {
	var list []byte
	for _, e := range entries {
		var msg []byte
		msg = appendProtoBytes(msg, 1, []byte(e.code))
		for _, d := range e.domains {
			var dm []byte
			dm = appendProtoVarint(dm, 1, uint64(d.typ))
			dm = appendProtoBytes(dm, 2, []byte(d.value))
			for _, attr := range d.attrs {
				var am []byte
				am = appendProtoBytes(am, 1, []byte(attr))
				am = appendProtoVarint(am, 2, 1)
				dm = appendProtoBytes(dm, 3, am)
			}
			msg = appendProtoBytes(msg, 2, dm)
		}
		list = appendProtoBytes(list, 1, msg)
	}
	return list
}
