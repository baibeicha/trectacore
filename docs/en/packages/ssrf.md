# Package `ssrf`

`import "github.com/baibeicha/trectacore/ssrf"`

Package `ssrf` enforces post-DNS IP address policies to prevent Server-Side Request Forgery (SSRF) and DNS-rebinding attacks against local or private networks.

## Variables

### `ErrBlocked`

```go
var ErrBlocked = errors.New("ssrf: target address blocked by policy")
```

Returned when a target socket IP violates the active SSRF policy.

## Types

### `Policy`

```go
type Policy struct {
	DenyPrivateNetworks bool
	AllowCIDRs          []string
	DenyCIDRs           []string
	DenyPorts           []uint16
}
```

Defines which destination IP ranges and ports are allowed or blocked.

- `DenyPrivateNetworks` (`bool`): Blocks loopback, private, link-local unicast/multicast, multicast, interface-local multicast, unspecified, CGNAT (`100.64.0.0/10`), reserved IPv4 (`240.0.0.0/4`), IPv4 "this network" (`0.0.0.0/8`), and IPv6 unique local (`fc00::/7`) addresses.
- `AllowCIDRs` (`[]string`): CIDR prefixes explicitly permitted even if `DenyPrivateNetworks` is enabled.
- `DenyCIDRs` (`[]string`): CIDR prefixes explicitly blocked. Evaluated before `AllowCIDRs`.
- `DenyPorts` (`[]uint16`): Destination TCP/UDP ports explicitly blocked by policy (e.g., SMTP or amplification ports).

### `Guard`

```go
type Guard struct {
	// unexported fields
}
```

Validates resolved IP addresses before and during socket connection setup.

#### `NewGuard`

```go
func NewGuard(p Policy) (*Guard, error)
```

Compiles a `Policy` into an immutable SSRF `Guard`. Returns an error if any CIDR in `AllowCIDRs` or `DenyCIDRs` fails to parse.

#### `(*Guard).HasDeniedPort`

```go
func (g *Guard) HasDeniedPort(port uint16) bool
```

Reports whether `port` is explicitly blocked by `DenyPorts`.

#### `(*Guard).CheckAddrPort`

```go
func (g *Guard) CheckAddrPort(ap netip.AddrPort) error
```

Validates `ap` against denied destination ports (`HasDeniedPort`) and IP address rules (`CheckAddr`).

#### `(*Guard).CheckAddr`

```go
func (g *Guard) CheckAddr(addr netip.Addr) error
```

Validates `addr` against explicit deny/allow prefixes and private network rules. Returns `nil` if `g` is `nil`. Unmaps IPv4-mapped IPv6 addresses (e.g., `::ffff:127.0.0.1`) before evaluation.

Evaluation order:
1. If `!addr.IsValid()`, returns `ErrBlocked`.
2. If `addr` matches any prefix in `DenyCIDRs`, returns `ErrBlocked`.
3. If `addr` matches any prefix in `AllowCIDRs`, returns `nil`.
4. If `DenyPrivateNetworks` is `true` and `addr` is non-public, returns `ErrBlocked`.

#### `(*Guard).DialerControl`

```go
func (g *Guard) DialerControl() func(network, address string, c syscall.RawConn) error
```

Returns a `net.Dialer.Control` hook that inspects the resolved destination socket address immediately prior to `connect(2)` via `CheckAddrPort`, stopping DNS rebinding. Returns `nil` if `g` is `nil`.

#### `(*Guard).PacketControl`

```go
func (g *Guard) PacketControl() func(network, address string, c syscall.RawConn) error
```

Returns a socket `Control` hook that validates UDP socket addresses against the SSRF policy via `CheckAddrPort`. Returns `nil` if `g` is `nil`.

## Usage Example

```go
guard, err := ssrf.NewGuard(ssrf.Policy{
	DenyPrivateNetworks: true,
	AllowCIDRs:          []string{"10.0.0.0/8"},
	DenyCIDRs:           []string{"10.0.0.1/32"},
})
if err != nil {
	log.Fatal(err)
}

dialer := &net.Dialer{
	Control: guard.DialerControl(),
}
```
