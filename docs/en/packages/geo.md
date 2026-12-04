# Package `geo`

`import "github.com/baibeicha/trectacore/geo"`

Package `geo` provides pure Go standard-library GeoIP and GeoSite matching supporting MaxMind MMDB, V2Ray/Xray `geoip.dat`/`geosite.dat` protobuf databases, plain-text CIDR/domain lists, and built-in offline fallback rules.

## Types

### `Matcher`

```go
type Matcher interface {
	MatchGeoIP(code string, ip netip.Addr) bool
	MatchGeoSite(category string, host string) bool
}
```

Evaluates GeoIP country/network codes and GeoSite domain categories.

### `Options`

```go
type Options struct {
	GeoIPPath              string
	GeoSitePath            string
	DisableBuiltinFallback bool
}
```

Configures `Load` when constructing a geo `DB`.

### `Stats`

```go
type Stats struct {
	GeoIPCodes        int    `json:"geoip_codes"`
	GeoIPPrefixes     int    `json:"geoip_prefixes"`
	GeoSiteCategories int    `json:"geosite_categories"`
	GeoSiteRules      int    `json:"geosite_rules"`
	BuiltinFallback   bool   `json:"builtin_fallback"`
	GeoIPFormat       string `json:"geoip_format,omitempty"`
	GeoSiteFormat     string `json:"geosite_format,omitempty"`
}
```

Reports loaded GeoIP and GeoSite entry counts and detected formats.

### `DB`

```go
type DB struct {
	// unexported fields
}
```

An immutable, concurrency-safe GeoIP and GeoSite matcher.

#### `Load`

```go
func Load(opts Options) (*DB, error)
```

Reads optional GeoIP and GeoSite databases from disk according to `opts`, initializing built-in offline fallback tables unless `DisableBuiltinFallback` is `true`.

#### `(*DB).MatchGeoIP`

```go
func (db *DB) MatchGeoIP(code string, ip netip.Addr) bool
```

Returns `true` if `ip` belongs to the GeoIP `code` (e.g., `"US"`, `"PRIVATE"`).

#### `(*DB).MatchedGeoIPCodes`

```go
func (db *DB) MatchedGeoIPCodes(ip netip.Addr) []string
```

Returns all GeoIP codes matching `ip`.

#### `(*DB).MatchGeoSite`

```go
func (db *DB) MatchGeoSite(category string, host string) bool
```

Returns `true` if `host` matches the GeoSite `category` (supports optional `@attr` or `@!attr` suffixes).

#### `(*DB).MatchedGeoSiteCategories`

```go
func (db *DB) MatchedGeoSiteCategories(host string) []string
```

Returns all GeoSite categories matching `host`.

#### `(*DB).Stats`

```go
func (db *DB) Stats() Stats
```

Returns summary statistics for the loaded databases.
