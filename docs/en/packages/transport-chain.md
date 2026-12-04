# Package `transport/chain`

`import "github.com/baibeicha/trectacore/transport/chain"`

Package `chain` implements a composite `transport.Dialer` that tunnels connections sequentially through an ordered list of proxy hops.

## Types

### `ConnDialer`

```go
type ConnDialer interface {
	DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error)
}
```

Upgrades or tunnels an existing `net.Conn` to reach a target address.

### `Hop`

```go
type Hop struct {
	Addr       string
	Dialer     transport.Dialer
	ConnDialer ConnDialer
}
```

Represents a single proxy hop in a `Chain`.

- `Addr`: Address of this hop as dialed by the previous hop (optional for the first hop).
- `Dialer`: Used when this hop is the first hop in the chain; also checked for `ConnDialer` if `ConnDialer` is `nil`.
- `ConnDialer`: Used to layer this hop over an existing connection when it is not the first hop.

### `Chain`

```go
type Chain struct {
	// unexported fields
}
```

Dials through an ordered sequence of hops to reach a destination.

- `New(hops ...Hop) (*Chain, error)`: Validates `hops` and returns a composite `Chain` dialer.
- `(*Chain).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`: Dials `addr` through all hops in sequence.
- `(*Chain).DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error)`: Tunnels `addr` over an existing `conn` through all hops.
