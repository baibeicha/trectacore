# Package `transport/vless`

`import "github.com/baibeicha/trectacore/transport/vless"`

Package `vless` implements an outbound VLESS v0 proxy transport supporting TCP, TLS, WebSocket, SplitHTTP (POST/GET streaming), UDP packet framing, and `DialOnConn` chaining.

## Types

### `Config`

```go
type Config struct {
	Addr               string
	UUID               string
	Flow               string
	TLS                bool
	ServerName         string
	ALPN               []string
	InsecureSkipVerify bool
	Transport          string
	Path               string
	HostHeader         string
	Headers            map[string]string
	LocalAddr          string
	Timeout            time.Duration
	Guard              *ssrf.Guard
	Control            func(network, address string, c syscall.RawConn) error
	PacketControl      func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
	BaseDialer         transport.Dialer
}
```

Configures a VLESS `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Establishes outbound TCP and UDP connections through a VLESS server. Implements `transport.PacketDialer`.

- `New(cfg Config) (*Dialer, error)`
- `NewFromSpec(spec transport.Spec) (*Dialer, error)`
- `(*Dialer).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`
- `(*Dialer).DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error)`
- `(*Dialer).DialPacket(ctx context.Context, addr string) (net.PacketConn, error)`

## Functions

### `Register`

```go
func Register(reg *transport.Registry)
```

Registers the `"vless"` factory in `reg`.
