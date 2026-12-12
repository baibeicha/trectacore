# Пакет `dns`

`import "github.com/baibeicha/trectacore/dns"`

Пакет `dns` реализует split-DNS резолвер на стандартной библиотеке Go с поддержкой UDP, TCP, DNS-over-TLS (DoT), DNS-over-HTTPS (DoH RFC 8484) и системного резолвера, с ограниченным LRU-кэшем и negative-кэшированием по TTL, квотами на домен, хуком `OnResolvedIP` и дедупликацией одновременных запросов (singleflight).

## Переменные

```go
var (
	ErrInvalidHost        = errors.New("dns: invalid host")
	ErrUnsupportedNetwork = errors.New("dns: unsupported network")
	ErrNoUpstreams        = errors.New("dns: no upstreams configured")
	ErrNameNotFound       = errors.New("dns: name not found")
	ErrRateLimited        = errors.New("dns: per-domain query budget exceeded")
)
```

- `ErrInvalidHost`: Возвращается при пустом или некорректном имени хоста.
- `ErrUnsupportedNetwork`: Возвращается для сетей, отличных от `ip`, `ip4`, `ip6`.
- `ErrNoUpstreams`: Возвращается, если не настроены upstream-резолверы.
- `ErrNameNotFound`: Возвращается при ответе NXDOMAIN или отсутствии записей.
- `ErrRateLimited`: Возвращается при превышении квоты запросов на домен в окне (`PerDomainMaxQueries` / `PerDomainWindow`).

## Типы

### `Resolver`

```go
type Resolver interface {
	LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}
```

Разрешает имена хостов в IP-адреса.

### `Rule`

```go
type Rule struct {
	DomainSuffix string
	Upstreams    []string
}
```

Направляет запросы для хостов, совпадающих с `DomainSuffix`, на указанные `Upstreams`.

### `Config`

```go
type Config struct {
	DefaultUpstreams    []string
	Rules               []Rule
	MinTTL              time.Duration
	MaxTTL              time.Duration
	NegativeTTL         time.Duration
	MaxCacheEntries     int
	PerDomainMaxQueries int
	PerDomainWindow     time.Duration
	QueryTimeout        time.Duration
	DoHUseGET           bool
	Dialer              func(ctx context.Context, network, addr string) (net.Conn, error)
	TLSConfig           *tls.Config
	HTTPClient          *http.Client
	Now                 func() time.Time
	OnResolvedIP        func(domain string, ip netip.Addr) error
}
```

Конфигурирует `SplitResolver`. Строки upstream поддерживают `"system"`, `"udp://..."`, `"tcp://..."`, `"tls://..."` (DoT), `"https://..."` (DoH) или `host:port` (по умолчанию UDP).

- `NegativeTTL`: Время жизни кэша для отрицательных ответов (`ErrNameNotFound`, по умолчанию 10s).
- `MaxCacheEntries`: Максимальное число записей в LRU-кэше (по умолчанию 8192).
- `PerDomainMaxQueries` / `PerDomainWindow`: Квота запросов на домен (окно по умолчанию 1m; при `PerDomainMaxQueries <= 0` ограничение отключено).
- `OnResolvedIP`: Опциональный хук, вызываемый для каждого разрешённого IP до возврата и кэширования (например, для проверки SSRF).

### `SplitResolver`

```go
type SplitResolver struct {
	// unexported fields
}
```

Маршрутизирует DNS-запросы по суффиксу домена, кэширует ответы по TTL и дедуплицирует одновременные одинаковые запросы.

#### `NewSplitResolver`

```go
func NewSplitResolver(cfg Config) (*SplitResolver, error)
```

Создаёт `SplitResolver` из `cfg`. По умолчанию `DefaultUpstreams` = `["system"]`, `MinTTL` = 1s, `MaxTTL` = 1h, `NegativeTTL` = 10s, `MaxCacheEntries` = 8192, `PerDomainWindow` = 1m, `QueryTimeout` = 5s.

#### `(*SplitResolver).LookupIP`

```go
func (r *SplitResolver) LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error)
```

Разрешает `host` для `network` (`"ip"`, `"ip4"`, `"ip6"`). IP-литералы возвращаются напрямую без сетевых запросов.

## Пример использования

```go
res, err := dns.NewSplitResolver(dns.Config{
	DefaultUpstreams: []string{"https://1.1.1.1/dns-query", "udp://8.8.8.8:53"},
	Rules: []dns.Rule{
		{DomainSuffix: "corp.local", Upstreams: []string{"udp://10.0.0.2:53"}},
	},
})
if err != nil {
	log.Fatal(err)
}
addrs, err := res.LookupIP(ctx, "ip4", "api.corp.local")
```
