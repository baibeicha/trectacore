# Пакет `presets`

`import "github.com/baibeicha/trectacore/presets"`

Пакет `presets` предоставляет полнофункциональные реестры и опции движка `trectacore`, включающие транспорты обхода DPI (`trojan`, `vless`, `ssh`, `shadowsocks`/`ss`), входящий слушатель `trojan` и атрибуцию процессов ОС.

В то время как `trectacore.CoreRegistry()` и `trectacore.CoreInboundRegistry()` изолируют корневой пакет `trectacore` от конкретных реализаций DPI-транспортов и инспекции процессов ОС, `presets` объединяет их для полнофункциональных конфигураций.

## Функции

### `DefaultRegistry`

```go
func DefaultRegistry() *transport.Registry
```

Возвращает `*transport.Registry`, предзаполненный `trectacore.CoreRegistry()` (`direct`, `block`, `http`, `https`, `socks5`), а также встроенными исходящими фабриками `"trojan"`, `"vless"`, `"ssh"` и `"shadowsocks"` / `"ss"`.

### `DefaultInboundRegistry`

```go
func DefaultInboundRegistry() *inbound.Registry
```

Возвращает `*inbound.Registry`, предзаполненный `trectacore.CoreInboundRegistry()` (`mixed`, `http`, `https-proxy`, `https`), а также фабрикой входящего слушателя `"trojan"`.

### `WithProcessAttribution`

```go
func WithProcessAttribution() trectacore.Option
```

Возвращает `trectacore.Option`, включающий атрибуцию процессов ОС для локальных соединений через `process.LookupByConn` и `trectacore.WithProcessLookup`.

### `EngineOptions`

```go
func EngineOptions() []trectacore.Option
```

Возвращает стандартный набор `[]trectacore.Option` для полнофункционального движка:
- `trectacore.WithTransportRegistry(DefaultRegistry())`
- `trectacore.WithInboundRegistry(DefaultInboundRegistry())`
- `WithProcessAttribution()`

## Пример использования

```go
cfg := trectacore.DefaultConfig()
engine, err := trectacore.New(cfg, presets.EngineOptions()...)
if err != nil {
	log.Fatal(err)
}
defer engine.Shutdown(context.Background())
```
