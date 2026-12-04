// Package geo provides pure Go standard-library GeoIP and GeoSite matching
// supporting MaxMind MMDB, V2Ray/Xray geoip.dat/geosite.dat protobuf databases,
// plain-text CIDR/domain lists, and built-in offline fallback rules.
package geo

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Matcher evaluates GeoIP country/network codes and GeoSite domain categories.
type Matcher interface {
	MatchGeoIP(code string, ip netip.Addr) bool
	MatchGeoSite(category string, host string) bool
}

// Options configures Load when constructing a geo DB.
type Options struct {
	GeoIPPath              string
	GeoSitePath            string
	DisableBuiltinFallback bool
}

// Stats reports loaded GeoIP and GeoSite entry counts.
type Stats struct {
	GeoIPCodes        int    `json:"geoip_codes"`
	GeoIPPrefixes     int    `json:"geoip_prefixes"`
	GeoSiteCategories int    `json:"geosite_categories"`
	GeoSiteRules      int    `json:"geosite_rules"`
	BuiltinFallback   bool   `json:"builtin_fallback"`
	GeoIPFormat       string `json:"geoip_format,omitempty"`
	GeoSiteFormat     string `json:"geosite_format,omitempty"`
}

// DB is an immutable, concurrency-safe GeoIP and GeoSite matcher.
type DB struct {
	disableBuiltin bool

	mmdb         *mmdbReader
	ipTable      *ipTable
	sites        map[string]*siteCategory
	builtinSites map[string]*siteCategory

	geoIPFormat   string
	geoSiteFormat string
}

// Load reads optional GeoIP and GeoSite databases from disk according to opts,
// initializing built-in offline fallback tables unless DisableBuiltinFallback is true.
func Load(opts Options) (*DB, error) {
	db := &DB{
		disableBuiltin: opts.DisableBuiltinFallback,
	}

	if !opts.DisableBuiltinFallback {
		db.builtinSites = buildBuiltinSites()
	}

	ipPath := strings.TrimSpace(opts.GeoIPPath)
	if ipPath != "" {
		if err := db.loadGeoIP(ipPath); err != nil {
			return nil, err
		}
	} else if opts.GeoIPPath != "" {
		return nil, fmt.Errorf("geo: geoip path is whitespace")
	}

	sitePath := strings.TrimSpace(opts.GeoSitePath)
	if sitePath != "" {
		if err := db.loadGeoSite(sitePath); err != nil {
			return nil, err
		}
	} else if opts.GeoSitePath != "" {
		return nil, fmt.Errorf("geo: geosite path is whitespace")
	}

	return db, nil
}

func (db *DB) loadGeoIP(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("geo: stat geoip %q: %w", path, err)
	}
	if info.IsDir() {
		tbl, err := loadGeoIPDir(path)
		if err != nil {
			return err
		}
		db.ipTable = tbl
		db.geoIPFormat = "cidr-dir"
		return nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("geo: read geoip %q: %w", path, err)
	}

	ext := strings.ToLower(filepath.Ext(path))

	// Auto-detect MMDB by metadata marker first, or explicit .mmdb extension.
	if hasMMDBMarker(data) {
		r, err := parseMMDB(data)
		if err != nil {
			return fmt.Errorf("geo: parse mmdb %q: %w", path, err)
		}
		db.mmdb = r
		db.geoIPFormat = "mmdb"
		return nil
	}
	if ext == ".mmdb" {
		return fmt.Errorf("geo: invalid mmdb %q: metadata marker not found", path)
	}

	// Explicit protobuf or text extensions.
	switch ext {
	case ".dat", ".pb":
		tbl, err := parseGeoIPDat(data)
		if err != nil {
			return fmt.Errorf("geo: parse geoip.dat %q: %w", path, err)
		}
		db.ipTable = tbl
		db.geoIPFormat = "dat"
		return nil
	case ".cidr", ".txt", ".list", ".conf":
		tbl, err := loadGeoIPTextBytes(data, defaultCodeFromPath(path))
		if err != nil {
			return fmt.Errorf("geo: parse geoip text %q: %w", path, err)
		}
		db.ipTable = tbl
		db.geoIPFormat = "cidr"
		return nil
	}

	// Content-based auto-detection for files without standard extensions.
	if looksLikeBinaryProtobuf(data) {
		if tbl, err := parseGeoIPDat(data); err == nil {
			db.ipTable = tbl
			db.geoIPFormat = "dat"
			return nil
		} else if bytes.IndexByte(data, 0) >= 0 {
			return fmt.Errorf("geo: parse geoip binary %q: %w", path, err)
		}
	}

	tbl, err := loadGeoIPTextBytes(data, defaultCodeFromPath(path))
	if err != nil {
		return fmt.Errorf("geo: parse geoip %q: %w", path, err)
	}
	db.ipTable = tbl
	db.geoIPFormat = "cidr"
	return nil
}

func (db *DB) loadGeoSite(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("geo: stat geosite %q: %w", path, err)
	}
	if info.IsDir() {
		sites, err := loadGeoSiteDir(path)
		if err != nil {
			return err
		}
		db.sites = sites
		db.geoSiteFormat = "text-dir"
		return nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("geo: read geosite %q: %w", path, err)
	}

	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".dat", ".pb":
		sites, err := parseGeoSiteDat(data)
		if err != nil {
			return fmt.Errorf("geo: parse geosite.dat %q: %w", path, err)
		}
		db.sites = sites
		db.geoSiteFormat = "dat"
		return nil
	case ".txt", ".list", ".conf", ".geosite":
		sites, err := loadGeoSiteTextBytes(data, defaultCodeFromPath(path))
		if err != nil {
			return fmt.Errorf("geo: parse geosite text %q: %w", path, err)
		}
		db.sites = sites
		db.geoSiteFormat = "text"
		return nil
	}

	if looksLikeBinaryProtobuf(data) {
		if sites, err := parseGeoSiteDat(data); err == nil {
			db.sites = sites
			db.geoSiteFormat = "dat"
			return nil
		} else if bytes.IndexByte(data, 0) >= 0 {
			return fmt.Errorf("geo: parse geosite binary %q: %w", path, err)
		}
	}

	sites, err := loadGeoSiteTextBytes(data, defaultCodeFromPath(path))
	if err != nil {
		return fmt.Errorf("geo: parse geosite %q: %w", path, err)
	}
	db.sites = sites
	db.geoSiteFormat = "text"
	return nil
}

// MatchGeoIP reports whether ip belongs to the GeoIP country or network code.
func (db *DB) MatchGeoIP(code string, ip netip.Addr) bool {
	if db == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	normCode := normalizeCode(code)
	if normCode == "" {
		return false
	}

	if !db.disableBuiltin && (normCode == "private" || normCode == "lan") {
		if isBuiltinPrivateIP(ip) {
			return true
		}
	}

	if db.mmdb != nil {
		if db.mmdb.lookupCode(ip) == normCode {
			return true
		}
	}
	if db.ipTable != nil {
		if db.ipTable.match(normCode, ip) {
			return true
		}
	}
	return false
}

// MatchedGeoIPCodes returns all loaded GeoIP country/network codes (plus built-in
// "private" when enabled) matching ip, sorted alphabetically.
func (db *DB) MatchedGeoIPCodes(ip netip.Addr) []string {
	if db == nil || !ip.IsValid() {
		return nil
	}
	ip = ip.Unmap()
	seen := make(map[string]struct{}, 4)
	var out []string
	add := func(code string) {
		code = normalizeCode(code)
		if code == "" {
			return
		}
		if _, ok := seen[code]; ok {
			return
		}
		seen[code] = struct{}{}
		out = append(out, code)
	}

	if !db.disableBuiltin && isBuiltinPrivateIP(ip) {
		add("private")
	}
	if db.mmdb != nil {
		if code := db.mmdb.lookupCode(ip); code != "" {
			add(code)
		}
	}
	if db.ipTable != nil {
		for _, code := range db.ipTable.matchedCodes(ip) {
			add(code)
		}
	}
	slices.Sort(out)
	return out
}

// MatchedGeoSiteCategories returns all loaded (and non-overridden built-in) GeoSite
// categories matching host, sorted alphabetically.
func (db *DB) MatchedGeoSiteCategories(host string) []string {
	if db == nil {
		return nil
	}
	normHost := normalizeHost(host)
	if normHost == "" {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	for name, sc := range db.sites {
		if sc != nil && sc.match("", false, normHost) {
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	if !db.disableBuiltin && db.builtinSites != nil {
		for name, sc := range db.builtinSites {
			if _, overridden := db.sites[name]; overridden {
				continue
			}
			if sc != nil && sc.match("", false, normHost) {
				if _, ok := seen[name]; !ok {
					seen[name] = struct{}{}
					out = append(out, name)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// MatchGeoSite reports whether host matches the GeoSite category selector
// (which may include an optional "@attr" or "@!attr" suffix).
func (db *DB) MatchGeoSite(category string, host string) bool {
	if db == nil {
		return false
	}
	normHost := normalizeHost(host)
	if normHost == "" {
		return false
	}
	baseCat, attr, negated := parseCategorySelector(category)
	if baseCat == "" {
		return false
	}

	if db.sites != nil {
		if sc, ok := db.sites[baseCat]; ok {
			return sc.match(attr, negated, normHost)
		}
	}
	if !db.disableBuiltin && db.builtinSites != nil {
		if sc, ok := db.builtinSites[baseCat]; ok {
			return sc.match(attr, negated, normHost)
		}
	}
	return false
}

// Stats reports counts of loaded/active GeoIP codes, prefixes, GeoSite categories, and rules.
func (db *DB) Stats() Stats {
	if db == nil {
		return Stats{}
	}
	st := Stats{
		BuiltinFallback: !db.disableBuiltin,
		GeoIPFormat:     db.geoIPFormat,
		GeoSiteFormat:   db.geoSiteFormat,
	}

	ipCodes := make(map[string]struct{})
	if db.mmdb != nil {
		for c := range db.mmdb.codes {
			ipCodes[c] = struct{}{}
		}
		st.GeoIPPrefixes += db.mmdb.prefixes
	}
	if db.ipTable != nil {
		for c := range db.ipTable.byCode {
			ipCodes[c] = struct{}{}
		}
		st.GeoIPPrefixes += db.ipTable.totalPrefixes
	}
	if !db.disableBuiltin {
		addedBuiltin := false
		if _, ok := ipCodes["private"]; !ok {
			ipCodes["private"] = struct{}{}
			addedBuiltin = true
		}
		if _, ok := ipCodes["lan"]; !ok {
			ipCodes["lan"] = struct{}{}
			addedBuiltin = true
		}
		if addedBuiltin {
			st.GeoIPPrefixes += builtinPrivatePrefixCount
		}
	}
	st.GeoIPCodes = len(ipCodes)

	seenCats := make(map[string]struct{}, len(db.sites)+len(db.builtinSites))
	for name, sc := range db.sites {
		seenCats[name] = struct{}{}
		st.GeoSiteRules += sc.ruleCount
	}
	if !db.disableBuiltin {
		for name, sc := range db.builtinSites {
			if _, overridden := seenCats[name]; !overridden {
				seenCats[name] = struct{}{}
				st.GeoSiteRules += sc.ruleCount
			}
		}
	}
	st.GeoSiteCategories = len(seenCats)
	return st
}

func normalizeCode(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func parseCategorySelector(raw string) (baseCat, attr string, negated bool) {
	cat := strings.ToLower(strings.TrimSpace(raw))
	if cat == "" {
		return "", "", false
	}
	b, a, hasAttr := strings.Cut(cat, "@")
	if !hasAttr {
		return b, "", false
	}
	baseCat = strings.TrimSpace(b)
	a = strings.TrimSpace(a)
	if strings.HasPrefix(a, "!") {
		negated = true
		attr = strings.TrimSpace(a[1:])
	} else {
		attr = a
	}
	return baseCat, attr, negated
}

func defaultCodeFromPath(path string) string {
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	if ext != "" {
		base = strings.TrimSuffix(base, ext)
	}
	return normalizeCode(base)
}

func looksLikeBinaryProtobuf(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return true
	}
	// GeoIPList and GeoSiteList both use field 1, wire type 2 => tag byte 0x0a.
	// Note that 0x0a is also '\n'; check if byte 1 is a valid varint/length-like byte
	// and buffer contains non-text control bytes.
	for _, b := range data {
		if b < 0x20 && b != '\t' && b != '\n' && b != '\r' {
			return true
		}
	}
	return false
}
