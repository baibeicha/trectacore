# Package `transport/trojan`

`import "github.com/baibeicha/trectacore/transport/trojan"`

Package `trojan` implements an outbound Trojan proxy transport supporting Trojan-over-TLS, optional WebSocket framing, UDP-over-TLS packet relay, and `DialOnConn` chaining.

## Types

### `Config`

```go
type Config struct {
	Addr               string
	Password           string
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

Configures a Trojan `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Establishes outbound TCP and UDP connections through a Trojan server. Implements `transport.PacketDialer`.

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

Registers the `"trojan"` factory in `reg`.
