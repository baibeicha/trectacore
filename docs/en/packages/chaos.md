# Package `chaos`

`import "github.com/baibeicha/trectacore/chaos"`

Package `chaos` provides fault-injection middleware for `http.RoundTripper` and `transport.Dialer`, supporting latency jitter, connection/request drops, HTTP error injection, token-bucket rate limiting, and bandwidth throttling.

## Variables

```go
var (
	ErrInjectedDrop = errors.New("chaos: dropped by fault injection")
	ErrRateLimited  = errors.New("chaos: rate limit exceeded")
)
```

- `ErrInjectedDrop`: Returned when a chaos rule drops a request or connection.
- `ErrRateLimited`: Returned by a wrapped `transport.Dialer` when a rule's token-bucket rate limit is exceeded.

## Context Functions

### `WithSubject` / `SubjectFromContext`

```go
func WithSubject(ctx context.Context, subject string) context.Context
func SubjectFromContext(ctx context.Context) string
```

Attaches and extracts a caller subject identifier in `context.Context` for rule matching.

### `WithOutbound` / `OutboundFromContext`

```go
func WithOutbound(ctx context.Context, outbound string) context.Context
func OutboundFromContext(ctx context.Context) string
```

Attaches and extracts a target outbound name in `context.Context` for rule matching.

## Types

### `Policy`

```go
type Policy struct {
	Disabled bool   `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	Rules    []Rule `json:"rules,omitempty" yaml:"rules,omitempty"`
}
```

Configures chaos fault-injection rules.

### `Rule`

```go
type Rule struct {
	Name string `json:"name,omitempty" yaml:"name,omitempty"`

	// Predicates
	Subjects     []string `json:"subjects,omitempty" yaml:"subjects,omitempty"`
	Host         string   `json:"host,omitempty" yaml:"host,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty" yaml:"domain_suffix,omitempty"`
	Ports        []uint16 `json:"ports,omitempty" yaml:"ports,omitempty"`
	Methods      []string `json:"methods,omitempty" yaml:"methods,omitempty"`
	Outbounds    []string `json:"outbounds,omitempty" yaml:"outbounds,omitempty"`

	// Actions
	LatencyMin   time.Duration `json:"latency_min,omitempty" yaml:"latency_min,omitempty"`
	LatencyMax   time.Duration `json:"latency_max,omitempty" yaml:"latency_max,omitempty"`
	DropRate     float64       `json:"drop_rate,omitempty" yaml:"drop_rate,omitempty"`
	ErrorRate    float64       `json:"error_rate,omitempty" yaml:"error_rate,omitempty"`
	StatusCodes  []int         `json:"status_codes,omitempty" yaml:"status_codes,omitempty"`
	RetryAfter   time.Duration `json:"retry_after,omitempty" yaml:"retry_after,omitempty"`
	RateLimitRPS float64       `json:"rate_limit_rps,omitempty" yaml:"rate_limit_rps,omitempty"`
	Burst        int           `json:"burst,omitempty" yaml:"burst,omitempty"`
	BandwidthBps int64         `json:"bandwidth_bps,omitempty" yaml:"bandwidth_bps,omitempty"`
}
```

Defines match predicates and fault-injection actions. All non-empty predicates must match for a rule to apply.

- `Subjects`, `Outbounds`: Exact strings or `"*"` wildcard.
- `Host`: Exact normalized hostname.
- `DomainSuffix`: Domain suffixes (e.g., `"example.com"` matches `example.com` and `*.example.com`).
- `Ports`: Destination port numbers.
- `Methods`: HTTP methods (case-insensitive).
- `LatencyMin`, `LatencyMax`: Uniformly distributed artificial delay before forwarding.
- `DropRate`: Probability `[0.0, 1.0]` of returning `ErrInjectedDrop`.
- `ErrorRate`: Probability `[0.0, 1.0]` of returning a synthetic HTTP error response (for `http.RoundTripper`).
- `StatusCodes`: HTTP status codes to sample from when `ErrorRate` triggers (defaults to `[503]`).
- `RetryAfter`: Optional `Retry-After` header duration on synthetic error/rate-limit responses.
- `RateLimitRPS`, `Burst`: Token-bucket rate limit in requests/connections per second.
- `BandwidthBps`: Bandwidth throttle in bytes per second applied to response bodies or `net.Conn` reads/writes.

### `Middleware`

```go
type Middleware struct {
	// unexported fields
}
```

Applies a compiled `Policy` to `http.RoundTripper` and `transport.Dialer` instances.

#### `NewMiddleware`

```go
func NewMiddleware(policy Policy) *Middleware
```

Compiles `policy` into a thread-safe `Middleware`.

#### `(*Middleware).WrapRoundTripper`

```go
func (m *Middleware) WrapRoundTripper(next http.RoundTripper) http.RoundTripper
```

Wraps `next` (or `http.DefaultTransport` if `nil`) with chaos fault injection.

#### `(*Middleware).WrapDialer`

```go
func (m *Middleware) WrapDialer(next transport.Dialer) transport.Dialer
```

Wraps `next` with chaos fault injection and connection throttling.

## Usage Example

```go
mw := chaos.NewMiddleware(chaos.Policy{
	Rules: []chaos.Rule{
		{
			Name:         "slow-api",
			DomainSuffix: []string{"api.example.com"},
			LatencyMin:   100 * time.Millisecond,
			LatencyMax:   300 * time.Millisecond,
			ErrorRate:    0.1,
			StatusCodes:  []int{502, 503},
		},
	},
})

dialer := mw.WrapDialer(baseDialer)
rt := mw.WrapRoundTripper(http.DefaultTransport)
```
