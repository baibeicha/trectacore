# Package `inbound`

`import "github.com/baibeicha/trectacore/inbound"`

Package `inbound` implements the inbound listener `Registry`, one-port protocol multiplexer (`Mixed`: HTTP/1.x, HTTP CONNECT, H2C, SOCKS4/4a, SOCKS5 TCP CONNECT & UDP ASSOCIATE), TLS-terminating `HTTPSProxy` (HTTP/1.1 & HTTP/2 `CONNECT` with mTLS, ACME, and masquerade fallback), `TunnelRegistry` for graceful drain and tenant revocation, public-server SSRF hardening, and Linux `splice(2)` zero-copy relay.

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

#### `(*PeekConn).DrainBuffered`

```go
func (c *PeekConn) DrainBuffered(dst io.Writer) (int64, error)
```

Writes any bytes currently buffered in the internal reader to `dst` without reading further from the underlying connection.

#### `(*PeekConn).UnwrapTCP`

```go
func (c *PeekConn) UnwrapTCP() (*net.TCPConn, bool)
```

Returns the underlying `*net.TCPConn` when no unread bytes remain buffered in the `PeekConn` reader.

### `Mixed`

```go
type Mixed struct {
	Backend              Backend
	H2CHandler           http.Handler
	RequireAuth          bool
	Auth                 *Authenticator
	TrustProxyHdrs       bool
	AllowLegacyProtocols bool
	TLSConfig            *tls.Config
	Tunnels              *TunnelRegistry
	SOCKS5Auth           func(username, password string) bool
	ErrorLog             *log.Logger
	// unexported fields
}
```

One-port protocol multiplexer supporting HTTP/1.x, HTTP CONNECT, unencrypted HTTP/2 (H2C), SOCKS4/4a, and SOCKS5 (TCP CONNECT & UDP ASSOCIATE), with optional TLS termination and `TunnelRegistry` tracking.

#### `NewMixed`

```go
func NewMixed(b Backend) *Mixed
```

Constructs a `Mixed` multiplexer backed by `b` (`AllowLegacyProtocols: true`, fresh `TunnelRegistry`).

#### `NewMixedFromSpec`

```go
func NewMixedFromSpec(spec Spec) (*Mixed, error)
```

Constructs a `Mixed` multiplexer configured from `spec`. Automatically disables `AllowLegacyProtocols` when authentication or TLS is enabled.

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

### `ListenerServer` & `Registry`

```go
type ListenerServer interface {
	Serve(ln net.Listener) error
	Shutdown(ctx context.Context) error
}

type Factory func(spec Spec) (ListenerServer, error)
```

- `NewRegistry() *Registry`: Initializes a registry pre-populated with `"mixed"`, `"http"`, `"https-proxy"`, and `"https"` factories.
- `(*Registry).Register(typ string, f Factory)`: Registers or replaces a listener factory (case-insensitive).
- `(*Registry).Has(typ string) bool`: Reports whether a factory is registered for `typ`.
- `(*Registry).Build(spec Spec) (ListenerServer, error)`: Instantiates a `ListenerServer` for `spec.Type` (defaults to `"mixed"`).

### `Spec` & Configuration Specs

`Spec` carries listener configuration (`Name`, `Type`, `Listen`, `Backend`, `Auth`, `TLS`, `ACME`, `Reality`, `Fallback`, `Transport`, `Users`, `Method`, `PreSharedKey`, `Password`, `TrustProxyHdrs`, `AllowLegacyProtocols`, `Guard`, `Tunnels`, `Services`, `Egress`, `Options`) into an inbound `Factory`.

Supporting spec structs: `AuthSpec`, `UserSpec`, `TLSSpec`, `ACMESpec`, `RealitySpec`, `FallbackSpec`, `TransportSpec`, `RateLimitSpec`, `EgressServiceSpec`, `EgressSpec`.

### `Authenticator`

- `NewAuthenticator(auth *AuthSpec, users []UserSpec) (*Authenticator, error)`: Builds an authenticator supporting Basic, Bearer, user/pass, and flat token credentials.
- `(*Authenticator).Required() bool`: Reports whether authentication is required.
- `(*Authenticator).AuthenticateHTTP(r *http.Request) (pipeline.Subject, bool, error)`: Authenticates an HTTP/CONNECT request.
- `(*Authenticator).AuthenticateSOCKS5(username, password string) (pipeline.Subject, bool)`: Authenticates a SOCKS5 RFC 1929 credential pair.

### `HTTPSProxy`

TLS-terminating HTTP/1.1 and HTTP/2 forward/`CONNECT` proxy with mTLS (rejecting external AIA/OCSP/CRL extensions), ACME (`http-01` / `tls-alpn-01`), and anti-probing masquerade fallback.

- `NewHTTPSProxy(cfg HTTPSProxyConfig) (*HTTPSProxy, error)` / `NewHTTPSProxyFromSpec(spec Spec) (*HTTPSProxy, error)`
- `(*HTTPSProxy).TLSConfig() *tls.Config`
- `(*HTTPSProxy).HTTPChallengeHandler(fallback http.Handler) http.Handler`
- `(*HTTPSProxy).Serve(ln net.Listener) error` / `(*HTTPSProxy).Shutdown(ctx context.Context) error`
- `(*HTTPSProxy).ServeHTTP(w http.ResponseWriter, r *http.Request)`

### `TunnelRegistry`

Tracks active long-lived proxy tunnels for graceful drain on shutdown and immediate per-tenant/per-host revocation.

- `NewTunnelRegistry() *TunnelRegistry`
- `(*TunnelRegistry).Register(tenantID, host string, closeFn func(reason string)) func()`
- `(*TunnelRegistry).RevokeTenant(tenantID, host string) int`
- `(*TunnelRegistry).Drain(ctx context.Context) error`
- `(*TunnelRegistry).ActiveCount() int`

### `HardeningOptions`

```go
type HardeningOptions struct {
	ControlAPIAddr string
	ProtectedPorts []uint16
	AllowSMTP      bool
}
```

## Functions

- `WithSubject(ctx context.Context, subj pipeline.Subject) context.Context` / `SubjectFromContext(ctx context.Context) (pipeline.Subject, bool)`: Attaches and extracts an authenticated `pipeline.Subject`.
- `SpliceRelayChunked(ctx context.Context, dst io.Writer, src io.Reader, idleTimeout time.Duration, counter *atomic.Int64) (int64, error)`: Copies in 1 MiB chunks, draining buffered bytes first and unwrapping `*net.TCPConn` on Linux to use `splice(2)` via `(*net.TCPConn).ReadFrom` (falling back to pooled `io.CopyBuffer` for TLS or wrapped connections).
- `IsPublicListenerType(typ string) bool`: Reports whether `typ` is an internet-facing listener (`vless-reality`, `reality`, `trojan`, `ss2022`, `https-proxy`, `https`, `2022-blake3-*`).
- `IsPublicListenAddr(listen string) bool`: Reports whether `listen` binds to a wildcard or non-loopback address.
- `ControlAPIPortFromAddr(addr string) (uint16, bool)`: Extracts a non-zero TCP port from `addr`.
- `HardenSSRFPolicy(p ssrf.Policy, opts HardeningOptions) ssrf.Policy`: Enforces strict anti-SSRF defaults (private/CGNAT/IMDS CIDRs, SMTP/amplifier/control ports) for public server deployments.
