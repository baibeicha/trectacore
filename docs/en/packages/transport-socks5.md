# Package `transport/socks5`

`import "github.com/baibeicha/trectacore/transport/socks5"`

Package `socks5` implements an outbound SOCKS5 (RFC 1928 / RFC 1929) `transport.Dialer` supporting `NO AUTH`, `USER/PASS`, `CONNECT`, `UDP ASSOCIATE`, and `DialOnConn` chaining.

## Types

### `Config`

```go
type Config struct {
	Addr      string
	Username  string
	Password  string
	LocalAddr string
	Timeout   time.Duration
	Guard     *ssrf.Guard
	Dialer    transport.Dialer
}
```

Configures a SOCKS5 `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Establishes outbound TCP and UDP connections through a SOCKS5 proxy. Implements `transport.PacketDialer`.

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

Registers `"socks5"` and `"socks"` factories in `reg`.
