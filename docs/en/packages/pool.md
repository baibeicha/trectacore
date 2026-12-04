# Package `pool`

`import "github.com/baibeicha/trectacore/pool"`

Package `pool` implements load balancing, sticky sessions, EWMA latency tracking, and temporary error quarantine across multiple outbound `transport.Dialer` instances.

## Variables

```go
var (
	ErrNoMembers         = errors.New("pool: no members configured")
	ErrPacketUnsupported = errors.New("pool: no member supports packet dialing")
)
```

- `ErrNoMembers`: Returned when a pool has no configured outbound members.
- `ErrPacketUnsupported`: Returned when no pool member implements `transport.PacketDialer`.

## Types

### `Strategy`

```go
type Strategy string

const (
	StrategyRoundRobin     Strategy = "round-robin"
	StrategyLeastLatency   Strategy = "least-latency"
	StrategyConsistentHash Strategy = "consistent-hash"
	StrategyStickySession  Strategy = "sticky-session"
	StrategySelect         Strategy = "select"
	StrategyURLTest        Strategy = "url-test"
	StrategyFallback       Strategy = "fallback"
)
```

Determines how the pool selects an upstream member.

### `MemberSpec`

```go
type MemberSpec struct {
	Name   string
	Dialer transport.Dialer
}
```

Defines a single outbound member in a `Pool`.

### `Options`

```go
type Options struct {
	Strategy      Strategy
	Selected      string
	Tolerance     time.Duration
	StickyTTL     time.Duration
	Cooldown      time.Duration
	FailThreshold int
}
```

Configures pool balancing and quarantine thresholds.

### `MemberHealth`

```go
type MemberHealth struct {
	Name             string    `json:"name"`
	LatencyMS        int64     `json:"latency_ms"`
	Active           bool      `json:"active"`
	Healthy          bool      `json:"healthy"`
	ConsecFailures   int64     `json:"consec_failures"`
	QuarantinedUntil time.Time `json:"quarantined_until,omitempty"`
}
```

Reports the live health and latency state of a single pool member.

### `PoolStatus`

```go
type PoolStatus struct {
	Strategy string         `json:"strategy"`
	Selected string         `json:"selected,omitempty"`
	Leader   string         `json:"leader"`
	Members  []MemberHealth `json:"members"`
}
```

Thread-safe snapshot of a `Pool`'s strategy, selection, leader, and member health.

### `Pool`

```go
type Pool struct {
	// unexported fields
}
```

Distributes dials across member `Dialer`s with passive quarantine support.

#### `New`

```go
func New(members []MemberSpec, opts Options) (*Pool, error)
```

Constructs a `Pool` from `members` and `opts`. Returns `ErrNoMembers` if `members` is empty.

#### `(*Pool).DialContext`

```go
func (p *Pool) DialContext(ctx context.Context, network, addr string) (net.Conn, error)
```

Dials `addr` using the pool's balancing strategy, falling back across healthy members on failure.

#### `(*Pool).DialWithKey`

```go
func (p *Pool) DialWithKey(ctx context.Context, network, addr, key string) (net.Conn, string, error)
```

Dials `addr` using `key` for sticky/consistent-hash selection and returns `(conn, memberName, err)`.

#### `(*Pool).DialPacket`

```go
func (p *Pool) DialPacket(ctx context.Context, addr string) (net.PacketConn, error)
```

Dials a packet connection using a member implementing `transport.PacketDialer`.

#### `(*Pool).DialPacketWithKey`

```go
func (p *Pool) DialPacketWithKey(ctx context.Context, addr, key string) (net.PacketConn, string, error)
```

Dials a packet connection using `key` and returns `(packetConn, memberName, err)`.

#### `(*Pool).Close`

```go
func (p *Pool) Close() error
```

Closes any pool members that implement `io.Closer`.

#### `(*Pool).IsHealthy`

```go
func (p *Pool) IsHealthy(name string) bool
```

Returns `true` if the named member is not currently quarantined.

#### `(*Pool).SetSelected`

```go
func (p *Pool) SetSelected(name string) bool
```

Sets the active member for `StrategySelect`. Returns `false` if `name` is not found.

#### `(*Pool).UpdateLatency`

```go
func (p *Pool) UpdateLatency(name string, rtt time.Duration, ok bool)
```

Records an active probe result for `name`.

#### `(*Pool).UpdateBatch`

```go
func (p *Pool) UpdateBatch(latencies map[string]time.Duration, dead map[string]bool)
```

Updates active probe latencies and dead flags for multiple members at once.

#### `(*Pool).Leader`

```go
func (p *Pool) Leader() string
```

Returns the name of the currently preferred member according to the active strategy.

#### `(*Pool).Status`

```go
func (p *Pool) Status() PoolStatus
```

Returns a `PoolStatus` snapshot.
