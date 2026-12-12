# Package `transport`

`import "github.com/baibeicha/trectacore/transport"`

Package `transport` defines pluggable outbound `Dialer` interfaces, a built-in SSRF-protected direct dialer, and a transport registry for protocol modules.

## Variables

```go
var ErrBlocked = errors.New("transport: destination blocked by route")
```

Returned by the `"block"` outbound transport (`BlockDialer`).

## Types

### `Dialer`

```go
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}
```

Establishes outbound TCP/UDP connections.

### `PacketDialer`

```go
type PacketDialer interface {
	DialPacket(ctx context.Context, addr string) (net.PacketConn, error)
}
```

Establishes outbound UDP/packet associations.

### `Spec`

```go
type Spec struct {
	Name               string
	Type               string
	Addr               string
	LocalAddr          string
	Username           string
	Password           string
	Bearer             string
	TLS                bool
	ServerName         string
	InsecureSkipVerify bool
	Timeout            time.Duration
	Guard              *ssrf.Guard
	Control            func(network, address string, c syscall.RawConn) error
	PacketControl      func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
	BaseDialer         Dialer

	Transport    string
	Path         string
	HostHeader   string
	Headers      map[string]string
	ALPN         []string
	Fingerprint  string
	Method       string
	UUID         string
	Flow         string
	PublicKey    string
	PrivateKey   string
	Passphrase   string
	PreSharedKey string
	ShortID      string
	KnownHosts   string
	Endpoint     string
	LocalIPs     []string
	DNSServers   []string
	MTU          int
	KeepAlive    time.Duration
	Options      map[string]any
}
```

Carries generic configuration values passed to transport factories.

### `Factory`

```go
type Factory func(spec Spec) (Dialer, error)
```

Constructs a `Dialer` from a transport `Spec`.

### `DirectDialer`

```go
type DirectDialer struct {
	// unexported fields
}
```

Connects directly to target hosts while enforcing SSRF policies. On Linux, when `LocalAddr` is configured, it sets `IP_BIND_ADDRESS_NO_PORT` and `IP_FREEBIND` via socket `Control` to avoid ephemeral port exhaustion and allow binding to non-local/floating egress IPs.

- `NewDirectDialer(spec Spec) (*DirectDialer, error)`
- `(*DirectDialer).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`
- `(*DirectDialer).DialPacket(ctx context.Context, addr string) (net.PacketConn, error)`

### `BlockDialer`

```go
type BlockDialer struct{}
```

Always returns `ErrBlocked`.

- `(BlockDialer).DialContext(context.Context, string, string) (net.Conn, error)`

### `Registry`

```go
type Registry struct {
	// unexported fields
}
```

Maps transport type names to `Factory` functions.

- `NewRegistry() *Registry`: Initializes a registry pre-populated with `"direct"` and `"block"`.
- `(*Registry).Register(typ string, f Factory)`: Registers a transport factory under `typ`.
- `(*Registry).Build(spec Spec) (Dialer, error)`: Builds a `Dialer` from `spec.Type`.

## Functions

### `ListenConfigWithReusePort`

```go
func ListenConfigWithReusePort() net.ListenConfig
```

Returns a `net.ListenConfig` with `SO_REUSEPORT` enabled on Linux (returns a default `net.ListenConfig` on other platforms).
