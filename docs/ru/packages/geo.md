# Пакет `geo`

`import "github.com/baibeicha/trectacore/geo"`

Пакет `geo` реализует сопоставление GeoIP и GeoSite на стандартной библиотеке Go с поддержкой MaxMind MMDB, protobuf-баз V2Ray/Xray `geoip.dat`/`geosite.dat`, текстовых списков CIDR/доменов и встроенных офлайн-правил.

## Типы

### `Matcher`

```go
type Matcher interface {
	MatchGeoIP(code string, ip netip.Addr) bool
	MatchGeoSite(category string, host string) bool
}
```

Проверяет коды стран/сетей GeoIP и категории доменов GeoSite.

### `Options`

```go
type Options struct {
	GeoIPPath              string
	GeoSitePath            string
	DisableBuiltinFallback bool
}
```

Параметры функции `Load` при создании `DB`.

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

Содержит статистику загруженных записей GeoIP и GeoSite и определённые форматы.

### `DB`

```go
type DB struct {
	// unexported fields
}
```

Неизменяемый, потокобезопасный матчер GeoIP и GeoSite.

#### `Load`

```go
func Load(opts Options) (*DB, error)
```

Читает опциональные базы GeoIP и GeoSite с диска согласно `opts`, инициализируя встроенные офлайн-таблицы, если `DisableBuiltinFallback` не равен `true`.

#### `(*DB).MatchGeoIP`

```go
func (db *DB) MatchGeoIP(code string, ip netip.Addr) bool
```

Возвращает `true`, если `ip` относится к коду GeoIP `code` (например, `"US"`, `"PRIVATE"`).

#### `(*DB).MatchedGeoIPCodes`

```go
func (db *DB) MatchedGeoIPCodes(ip netip.Addr) []string
```

Возвращает все коды GeoIP, соответствующие `ip`.

#### `(*DB).MatchGeoSite`

```go
func (db *DB) MatchGeoSite(category string, host string) bool
```

Возвращает `true`, если `host` соответствует категории GeoSite `category` (поддерживаются суффиксы `@attr` и `@!attr`).

#### `(*DB).MatchedGeoSiteCategories`

```go
func (db *DB) MatchedGeoSiteCategories(host string) []string
```

Возвращает все категории GeoSite, соответствующие `host`.

#### `(*DB).Stats`

```go
func (db *DB) Stats() Stats
```

Возвращает сводную статистику загруженных баз.
