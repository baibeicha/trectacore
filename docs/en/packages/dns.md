# Package `dns`

`import "github.com/baibeicha/trectacore/dns"`

Package `dns` implements a pure-stdlib split-DNS resolver supporting UDP, TCP, DNS-over-TLS (DoT), DNS-over-HTTPS (DoH RFC 8484), and system resolution, with TTL caching and singleflight query deduplication.

## Variables

```go
var (
	ErrInvalidHost        = errors.New("dns: invalid host")
	ErrUnsupportedNetwork = errors.New("dns: unsupported network")
	ErrNoUpstreams        = errors.New("dns: no upstreams configured")
	ErrNameNotFound       = errors.New("dns: name not found")
)
```

- `ErrInvalidHost`: Returned when a host name is empty or malformed.
- `ErrUnsupportedNetwork`: Returned for networks other than `ip`, `ip4`, or `ip6`.
- `ErrNoUpstreams`: Returned when no upstream resolvers are configured.
- `ErrNameNotFound`: Returned when DNS responds with NXDOMAIN or no records.

## Types

### `Resolver`

```go
type Resolver interface {
	LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}
```

Resolves hostnames to IP addresses.

### `Rule`

```go
type Rule struct {
	DomainSuffix string
	Upstreams    []string
}
```

Routes queries for hosts matching `DomainSuffix` to specific `Upstreams`.

### `Config`

```go
type Config struct {
	DefaultUpstreams []string
	Rules            []Rule
	MinTTL           time.Duration
	MaxTTL           time.Duration
	QueryTimeout     time.Duration
	DoHUseGET        bool
	Dialer           func(ctx context.Context, network, addr string) (net.Conn, error)
	TLSConfig        *tls.Config
	HTTPClient       *http.Client
	Now              func() time.Time
}
```

Configures a `SplitResolver`. Upstream strings support `"system"`, `"udp://..."`, `"tcp://..."`, `"tls://..."` (DoT), `"https://..."` (DoH), or bare `host:port` (defaults to UDP).

### `SplitResolver`

```go
type SplitResolver struct {
	// unexported fields
}
```

Routes DNS lookups by domain suffix to configured upstreams, caches responses by TTL, and deduplicates concurrent identical queries.

#### `NewSplitResolver`

```go
func NewSplitResolver(cfg Config) (*SplitResolver, error)
```

Constructs a `SplitResolver` from `cfg`. Defaults `DefaultUpstreams` to `["system"]` if empty, `MinTTL` to 1s, `MaxTTL` to 1h, and `QueryTimeout` to 5s.

#### `(*SplitResolver).LookupIP`

```go
func (r *SplitResolver) LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error)
```

Resolves `host` for `network` (`"ip"`, `"ip4"`, `"ip6"`). IP literals are returned directly without network I/O.

## Usage Example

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
