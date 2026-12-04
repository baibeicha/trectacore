# Package `transport/ssh`

`import "github.com/baibeicha/trectacore/transport/ssh"`

Package `ssh` implements an outbound SSH tunnel `transport.Dialer` with multiplexed `*ssh.Client` session reuse, singleflight reconnection, periodic keepalives, key/password authentication, and known-hosts verification.

## Types

### `Config`

```go
type Config struct {
	Addr               string
	Username           string
	Password           string
	PrivateKey         string
	Passphrase         string
	KnownHosts         string
	InsecureSkipVerify bool
	Timeout            time.Duration
	KeepAlive          time.Duration
	LocalAddr          string
	Guard              *ssrf.Guard
	Control            func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
	BaseDialer         transport.Dialer
}
```

Configures an SSH tunnel `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Establishes outbound TCP connections tunneled through an SSH server, multiplexing streams over a shared `*ssh.Client`.

- `New(cfg Config) (*Dialer, error)`
- `NewFromSpec(spec transport.Spec) (*Dialer, error)`
- `(*Dialer).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`
- `(*Dialer).Close() error`

## Functions

### `Register`

```go
func Register(reg *transport.Registry)
```

Registers the `"ssh"` factory in `reg`.
