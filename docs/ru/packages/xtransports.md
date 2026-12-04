# Пакет `xtransports`

`import "github.com/baibeicha/trectacore/xtransports"`

Пакет `xtransports` регистрирует расширенные прокси-транспорты второй фазы (`wireguard`, `masque`, `vless-reality`, `ss2022` и умную диспетчеризацию `vless`/`shadowsocks`) в `transport.Registry`.

## Функции

### `RegisterAll`

```go
func RegisterAll(reg *transport.Registry)
```

Регистрирует следующие типы транспортов в `reg` (ничего не делает, если `reg == nil`):
- `wireguard` (`xtransports/wireguard`)
- `masque` (`xtransports/masque`)
- `vless-reality` (`xtransports/reality`)
- `ss2022` (`xtransports/ss2022`)
- `shadowsocks` / `ss`: Направляет методы `2022-blake3-*` в `xtransports/ss2022`, а методы SIP002 AEAD — в `transport/shadowsocks`.
- `vless`: Направляет конфигурации с заданными `PublicKey` или `Fingerprint` в `xtransports/reality`, иначе — в `transport/vless`.
