# Package `tun`

`import "github.com/baibeicha/trectacore/tun"`

Package `tun` implements a full TUN device runner, gVisor user-space TCP/IP stack (`Stack`), FakeIP DNS pool (`FakeIPPool`), OS route/DNS configuration (Linux netlink & Windows Wintun), and diagnostic utilities.

## Constants & Variables

- `WintunVersion = "0.14.1"`: Bundled Wintun DLL version on Windows.
- `ErrUnsupportedPlatform`: Returned on platforms without TUN device configuration support.

## Types

### `Config`

```go
type Config struct {
	Name          string
	MTU           int
	Addr          string
	DNS           string
	TUNFD         int
	ExcludeCIDRs  []string
	BypassDomains []string
	FakeIPPrefix  string
	DNSFallback   dns.Resolver
	Subject       pipeline.Subject
}
```

Configures a TUN `Runner`.

### `Backend`

```go
type Backend interface {
	DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}
```

Outbound dialer interface used by `Stack` to forward intercepted TCP streams and UDP datagrams.

### `TargetPacketBackend`

Optional `Backend` extension that accepts target-addressed packet dials (`DialTargetPacket`).

### `Runner`

```go
type Runner struct {
	// unexported fields
}
```

Manages a WireGuard TUN device, OS route/address configuration, a `FakeIPPool`, and a gVisor `Stack` bridging packets to a `Backend`.

- `NewRunner(cfg Config, backend Backend) (*Runner, error)`
- `(*Runner).Start(ctx context.Context) error`
- `(*Runner).Close() error`

### `FakeIPConfig` / `FakeIPPool`

Manages synthetic IPv4 addresses (default `198.18.0.0/15`) for intercepted DNS queries with LRU eviction and domain bypass support.

- `NewFakeIPPool(cfg FakeIPConfig) (*FakeIPPool, error)`
- `(*FakeIPPool).Prefix() netip.Prefix`
- `(*FakeIPPool).Contains(ip netip.Addr) bool`
- `(*FakeIPPool).LookupDomain(ip netip.Addr) (string, bool)`
- `(*FakeIPPool).Allocate(domain string) (netip.Addr, error)`
- `(*FakeIPPool).IsBypassed(domain string) bool`
- `(*FakeIPPool).HandleDNSQuery(ctx context.Context, query []byte, fallback dns.Resolver) ([]byte, error)`

### `Stack`

User-space gVisor TCP/IP stack handling TCP, UDP, and FakeIP DNS interception.

### `Diagnostic`

Platform network/TUN diagnostic report returned by `Diagnose()`.

## Functions

- `Diagnose() Diagnostic`: Inspects host TUN readiness and routing state.
- `FindWintunDLL() (string, bool)`: Locates `wintun.dll` on Windows.
- `EnsureWintunDLL(ctx context.Context) (string, error)`: Ensures `wintun.dll` is present on Windows.
- `InstallWintun(ctx context.Context, opts WintunOptions) (string, error)`: Downloads and verifies `wintun.dll` on Windows.
