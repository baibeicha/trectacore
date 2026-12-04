# Package `xtransports`

`import "github.com/baibeicha/trectacore/xtransports"`

Package `xtransports` registers Phase 2 extended proxy transports (`wireguard`, `masque`, `vless-reality`, `ss2022`, and smart `vless`/`shadowsocks` dispatch) into a `trectacore` `transport.Registry`.

## Functions

### `RegisterAll`

```go
func RegisterAll(reg *transport.Registry)
```

Registers the following transport types into `reg` (no-op if `reg` is `nil`):
- `wireguard` (`xtransports/wireguard`)
- `masque` (`xtransports/masque`)
- `vless-reality` (`xtransports/reality`)
- `ss2022` (`xtransports/ss2022`)
- `shadowsocks` / `ss`: Routes `2022-blake3-*` methods to `xtransports/ss2022` and SIP002 AEAD methods to `transport/shadowsocks`.
- `vless`: Routes specs with `PublicKey` or `Fingerprint` set to `xtransports/reality`, otherwise to `transport/vless`.
