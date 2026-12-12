# Package `presets`

`import "github.com/baibeicha/trectacore/presets"`

Package `presets` provides full-featured `trectacore` registries and engine options including DPI-evasion transports (`trojan`, `vless`, `ssh`, `shadowsocks`/`ss`), the `trojan` inbound listener, and OS process attribution.

While `trectacore.CoreRegistry()` and `trectacore.CoreInboundRegistry()` keep the core `trectacore` package decoupled from DPI transport implementations and OS process inspection, `presets` wires them all together for full-featured deployments.

## Functions

### `DefaultRegistry`

```go
func DefaultRegistry() *transport.Registry
```

Returns a `*transport.Registry` pre-populated with `trectacore.CoreRegistry()` (`direct`, `block`, `http`, `https`, `socks5`) plus built-in `"trojan"`, `"vless"`, `"ssh"`, and `"shadowsocks"` / `"ss"` outbound factories.

### `DefaultInboundRegistry`

```go
func DefaultInboundRegistry() *inbound.Registry
```

Returns an `*inbound.Registry` pre-populated with `trectacore.CoreInboundRegistry()` (`mixed`, `http`, `https-proxy`, `https`) plus the `"trojan"` inbound listener factory.

### `WithProcessAttribution`

```go
func WithProcessAttribution() trectacore.Option
```

Returns a `trectacore.Option` that enables OS process attribution for local connections using `process.LookupByConn` via `trectacore.WithProcessLookup`.

### `EngineOptions`

```go
func EngineOptions() []trectacore.Option
```

Returns the standard `[]trectacore.Option` slice for full-featured engines:
- `trectacore.WithTransportRegistry(DefaultRegistry())`
- `trectacore.WithInboundRegistry(DefaultInboundRegistry())`
- `WithProcessAttribution()`

## Usage Example

```go
cfg := trectacore.DefaultConfig()
engine, err := trectacore.New(cfg, presets.EngineOptions()...)
if err != nil {
	log.Fatal(err)
}
defer engine.Shutdown(context.Background())
```
