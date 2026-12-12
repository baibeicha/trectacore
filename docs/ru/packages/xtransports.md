# Пакет `xtransports`

`import "github.com/baibeicha/trectacore/xtransports"`

Пакет `xtransports` регистрирует расширенные прокси-транспорты (`wireguard`, `masque`, `vless-reality`, `ss2022` и умную диспетчеризацию `vless`/`shadowsocks`) в `transport.Registry`, а также расширенные серверные слушатели третьей фазы (`vless-reality`/`reality`, `ss2022`/`2022-blake3-*`) в `inbound.Registry`.

## Функции

### `RegisterAll`

```go
func RegisterAll(reg *transport.Registry)
```

Регистрирует следующие исходящие типы транспортов в `reg` (ничего не делает, если `reg == nil`):
- `wireguard` (`xtransports/wireguard`)
- `masque` (`xtransports/masque`)
- `vless-reality` (`xtransports/reality`)
- `ss2022` (`xtransports/ss2022`)
- `shadowsocks` / `ss`: Направляет методы `2022-blake3-*` в `xtransports/ss2022`, а методы SIP002 AEAD — в `transport/shadowsocks`.
- `vless`: Направляет конфигурации с заданными `PublicKey` или `Fingerprint` в `xtransports/reality`, иначе — в `transport/vless`.

### `RegisterInboundAll`

```go
func RegisterInboundAll(reg *inbound.Registry)
```

Регистрирует расширенные входящие прокси-серверы третьей фазы в `reg` (ничего не делает, если `reg == nil`):
- `vless-reality` / `reality` (`xtransports/reality`): Сервер VLESS+REALITY (`reality.RegisterInbound`, `reality.NewServer`, `reality.NewServerFromSpec`, `reality.GenerateX25519Keypair`) с аутентификацией X25519 в ClientHello, генерацией временных сертификатов и прозрачным splice-fallback к целевому сайту.
- `ss2022` / `2022-blake3-*` (`xtransports/ss2022`): TCP и UDP сервер Shadowsocks 2022 (`ss2022.RegisterInbound`, `ss2022.NewServer`, `ss2022.NewServerFromSpec`) с поддержкой многопользовательских PSK (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`) и защитой UDP от replay-атак.
