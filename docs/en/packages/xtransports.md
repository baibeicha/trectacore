# Package `xtransports`

`import "github.com/baibeicha/trectacore/xtransports"`

Package `xtransports` registers extended proxy transports (`wireguard`, `masque`, `vless-reality`, `ss2022`, and smart `vless`/`shadowsocks` dispatch) into a `trectacore` `transport.Registry`, as well as Phase 3 extended inbound proxy servers (`vless-reality`/`reality`, `ss2022`/`2022-blake3-*`) into an `inbound.Registry`.

## Functions

### `RegisterAll`

```go
func RegisterAll(reg *transport.Registry)
```

Registers the following outbound transport types into `reg` (no-op if `reg` is `nil`):
- `wireguard` (`xtransports/wireguard`)
- `masque` (`xtransports/masque`)
- `vless-reality` (`xtransports/reality`)
- `ss2022` (`xtransports/ss2022`)
- `shadowsocks` / `ss`: Routes `2022-blake3-*` methods to `xtransports/ss2022` and SIP002 AEAD methods to `transport/shadowsocks`.
- `vless`: Routes specs with `PublicKey` or `Fingerprint` set to `xtransports/reality`, otherwise to `transport/vless`.

### `RegisterInboundAll`

```go
func RegisterInboundAll(reg *inbound.Registry)
```

Registers Phase 3 extended inbound proxy servers into `reg` (no-op if `reg` is `nil`):
- `vless-reality` / `reality` (`xtransports/reality`): VLESS+REALITY server (`reality.RegisterInbound`, `reality.NewServer`, `reality.NewServerFromSpec`, `reality.GenerateX25519Keypair`) with X25519 ClientHello authentication, temporal cert minting, and transparent fallback splicing.
- `ss2022` / `2022-blake3-*` (`xtransports/ss2022`): Shadowsocks 2022 TCP & UDP server (`ss2022.RegisterInbound`, `ss2022.NewServer`, `ss2022.NewServerFromSpec`) with multi-user PSK support (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`) and UDP replay-window protection.
