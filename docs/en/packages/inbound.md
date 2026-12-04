# Package `inbound`

`import "github.com/baibeicha/trectacore/inbound"`

Package `inbound` implements the one-port protocol multiplexer (`Mixed`) and proxy protocol handlers (HTTP/1.x, HTTP CONNECT, H2C, SOCKS4/4a, SOCKS5 TCP CONNECT & UDP ASSOCIATE) for `trectacore`.

## Variables

```go
var (
	ErrUnsupportedProtocol = errors.New("inbound: unsupported protocol")
	ErrNilBackend          = errors.New("inbound: nil backend")
)
```

- `ErrUnsupportedProtocol`: Returned when an incoming connection does not match any supported proxy or HTTP protocol.
- `ErrNilBackend`: Returned when `Mixed` is started without a `Backend`.

## Types

### `Backend`

```go
type Backend interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request)
	DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}
```

Handles decoded inbound HTTP requests and outbound TCP/UDP dials.

### `PeekConn`

```go
type PeekConn struct {
	net.Conn
	// unexported fields
}
```

Wraps a `net.Conn` with a `*bufio.Reader` so initial bytes can be inspected via `Peek` without consuming them.

#### `NewPeekConn`

```go
func NewPeekConn(conn net.Conn) *PeekConn
```

Wraps `conn` in a `PeekConn` (or returns it as-is if already a `*PeekConn`).

#### `(*PeekConn).Peek`

```go
func (c *PeekConn) Peek(n int) ([]byte, error)
```

Returns the next `n` bytes without advancing the reader.

#### `(*PeekConn).Read`

```go
func (c *PeekConn) Read(p []byte) (int, error)
```

Reads data from the buffered reader, draining any peeked bytes first.

#### `(*PeekConn).CloseWrite`

```go
func (c *PeekConn) CloseWrite() error
```

Forwards TCP half-close to the underlying connection when supported.

### `Mixed`

```go
type Mixed struct {
	Backend     Backend
	H2CHandler  http.Handler
	RequireAuth bool
	SOCKS5Auth  func(username, password string) bool
	ErrorLog    *log.Logger
	// unexported fields
}
```

One-port protocol multiplexer supporting HTTP/1.x, HTTP CONNECT, unencrypted HTTP/2 (H2C), SOCKS4/4a, and SOCKS5 (TCP CONNECT & UDP ASSOCIATE).

#### `NewMixed`

```go
func NewMixed(b Backend) *Mixed
```

Constructs a `Mixed` multiplexer backed by `b`.

#### `(*Mixed).Serve`

```go
func (m *Mixed) Serve(ln net.Listener) error
```

Accepts incoming connections on `ln` and dispatches each to `ServeConn` until `ln` is closed or `Shutdown`/`Close` is called.

#### `(*Mixed).ServeConn`

```go
func (m *Mixed) ServeConn(ctx context.Context, conn net.Conn) error
```

Peeks the initial bytes of `conn` and routes it to SOCKS4, SOCKS5, H2C, or HTTP/1.x.

#### `(*Mixed).Shutdown`

```go
func (m *Mixed) Shutdown(ctx context.Context) error
```

Gracefully shuts down listeners and active connections.

#### `(*Mixed).Close`

```go
func (m *Mixed) Close() error
```

Immediately closes all listeners and active connections.
