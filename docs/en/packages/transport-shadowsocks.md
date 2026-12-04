# Package `transport/shadowsocks`

`import "github.com/baibeicha/trectacore/transport/shadowsocks"`

Package `shadowsocks` implements an outbound Shadowsocks SIP002 AEAD transport (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) supporting TCP (`DialContext`, `DialOnConn`) and UDP (`DialPacket`).

## Types

### `Config`

```go
type Config struct {
	Addr          string
	Method        string
	Password      string
	LocalAddr     string
	Timeout       time.Duration
	Guard         *ssrf.Guard
	Control       func(network, address string, c syscall.RawConn) error
	PacketControl func(network, address string, c syscall.RawConn) error
	Resolver      dns.Resolver
	BaseDialer    transport.Dialer
}
```

Configures a Shadowsocks `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Establishes outbound TCP and UDP connections through a Shadowsocks server. Implements `transport.PacketDialer`.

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

Registers `"shadowsocks"` and `"ss"` factories in `reg`.
