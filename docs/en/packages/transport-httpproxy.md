# Package `transport/httpproxy`

`import "github.com/baibeicha/trectacore/transport/httpproxy"`

Package `httpproxy` implements an outbound HTTP/HTTPS `CONNECT` proxy `transport.Dialer` with Basic/Bearer authentication, optional TLS, and `DialOnConn` chaining support.

## Types

### `Config`

```go
type Config struct {
	Addr      string
	Username  string
	Password  string
	Bearer    string
	UseTLS    bool
	TLSConfig *tls.Config
	LocalAddr string
	Timeout   time.Duration
	Guard     *ssrf.Guard
	Dialer    transport.Dialer
}
```

Configures an HTTP/HTTPS `CONNECT` proxy dialer.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Establishes outbound TCP connections through an HTTP/HTTPS `CONNECT` proxy.

- `New(cfg Config) (*Dialer, error)`: Creates a `Dialer` from `cfg`.
- `NewFromSpec(spec transport.Spec) (*Dialer, error)`: Creates a `Dialer` from a `transport.Spec`.
- `(*Dialer).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`: Dials `addr` via `CONNECT`.
- `(*Dialer).DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error)`: Performs `CONNECT` over an existing `conn`.

## Functions

### `Register`

```go
func Register(reg *transport.Registry)
```

Registers `"http"` and `"https"` factories in `reg`.
