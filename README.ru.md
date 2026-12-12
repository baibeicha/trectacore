# trectacore

[English](README.md)

Встраиваемое сетевое прокси-ядро и движок исходящей маршрутизации на Go (`Apache-2.0`) с поддержкой *in-process* интеграции (`http.RoundTripper`, `Dialer.DialContext`), встроенных прокси-серверов, атомарного hot-reload, защиты от SSRF и модульных транспортов.

## Установка

Основной модуль (Go 1.27.5+):

```bash
go get github.com/baibeicha/trectacore@v0.1.0-b.1
```

Опциональные субмодули:

```bash
# TUN-интерфейс (gVisor netstack, Linux Netlink, Windows Wintun, Android FD)
go get github.com/baibeicha/trectacore/tun@v0.1.0-b.2

# Расширенные транспорты (VLESS REALITY, Shadowsocks 2022, WireGuard, MASQUE)
go get github.com/baibeicha/trectacore/xtransports@v0.1.0-b.2
```

## Быстрый старт

```go
package main

import (
	"context"
	"log"
	"net/http"

	"github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/presets"
	"github.com/baibeicha/trectacore/xtransports"
)

func main() {
	reg := presets.DefaultRegistry()
	xtransports.RegisterAll(reg) // опционально: подключить расширенные транспорты

	inReg := presets.DefaultInboundRegistry()
	xtransports.RegisterInboundAll(inReg) // опционально: подключить расширенные серверные слушатели

	cfg := trectacore.DefaultConfig()
	engine, err := trectacore.New(
		cfg,
		trectacore.WithTransportRegistry(reg),
		trectacore.WithInboundRegistry(inReg),
		presets.WithProcessAttribution(),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Shutdown(context.Background())

	client := &http.Client{
		Transport: engine.RoundTripper(),
	}
	_ = client
}
```

## Engine

`Engine` управляет конфигурацией в рантайме, маршрутизацией, DNS, проверками SSRF, пулами апстримов, входящими слушателями и телеметрией.

### In-process интеграция и прокси-сервер

- `New(cfg *Config, opts ...Option) (*Engine, error)`: валидирует `cfg` и инициализирует движок, используя по умолчанию `CoreRegistry()` (`direct`, `block`, `http`/`https`, `socks5`) и `CoreInboundRegistry()` (`mixed`, `http`, `https-proxy`, `https`). Опции: `WithTransportRegistry`, `WithInboundRegistry`, `WithVCRStore`, `WithMITMCA`, `WithGeoMatcher`, `WithProcessLookup`, `WithPolicyEnforcer`.
- **Пресеты (`trectacore/presets`)**: опциональные полнофункциональные реестры и хелперы (`DefaultRegistry` с `trojan`, `vless`, `ssh`, `shadowsocks`/`ss`; `DefaultInboundRegistry` с `trojan`; `WithProcessAttribution`; `EngineOptions`).
- `RoundTripper(opts ...ClientOption) http.RoundTripper`: возвращает `http.RoundTripper`, применяющий маршрутизацию, SSRF Guard, MITM/VCR/Chaos middleware и пулы апстримов. Поддерживает `WithClientSubject`.
- `Dialer(opts ...DialOption) *Dialer`: возвращает дайлер с методом `DialContext(ctx, network, addr)` (`WithDialSubject`, `WithContextSubject`).
- `DialTarget` / `DialPacket` / `DialTargetPacket`: прямое открытие TCP-соединений и UDP-пакетов для `pipeline.Subject`.
- `ListenAndServe(ctx)` / `Serve(ln)` / `ServeListener(cfg, ln)` / `ServeHTTP`: запуск входящих слушателей `mixed` (HTTP + SOCKS4/SOCKS5 TCP/UDP), `http`, `https-proxy`/`https` (HTTP/1.1 и HTTP/2 `CONNECT` с mTLS, ACME и маскирующим fallback), а также `trojan`, `vless-reality` и `ss2022` с поддержкой `TunnelRegistry` (`Engine.TunnelRegistry`, `Engine.RevokeTenant`) и zero-copy релеем `splice(2)` на Linux (`inbound.SpliceRelayChunked`).

### Жизненный цикл

- `Reload(cfg *Config) error`: валидирует `cfg` и атомарно подменяет активный `runtimeState` (`atomic.Pointer`). Закрывает idle HTTP-транспорты и дренирует stateful-транспорты (`io.Closer`) после обнуления `activeConns` (с таймаутом дренирования 30 с).
- `Shutdown(ctx context.Context) error`: закрывает слушатели и мультиплексоры, ожидает завершения активных соединений и дренирования до истечения `ctx`, после чего закрывает транспорты и внутреннее хранилище VCR.

### Диагностика и пробинг

- `ExplainRoute(in router.Input) RouteExplanation`: вычисляет авторизацию и маршрут без установки соединения; возвращает `Allowed`, `DeniedReason`, `MatchedRuleIndex`, `MatchedRuleGroup`, `MatchedSource`, `TargetOutbound`, `ResolvedLeader`, `GraphHops` и `PoolStatus`.
- `ProbeOutbound(ctx, outboundName, testURL, geoURL string) ProbeResult`: выполняет одиночный HTTP GET через указанный outbound для замера `LatencyMS` и (если задан `geoURL`) определения выходного IP и Geo-метаданных.
- `ProbeOutboundConfig(ctx, reg, ob, testURL, timeout) ProbeResult`: автономный пробник для `OutboundConfig` без запущенного `Engine`.
- `BenchmarkOutbounds(ctx, testURL) []ProbeResult`: параллельно тестирует все настроенные outbound'ы (кроме `block`).
- `BenchmarkGroup(ctx, groupName, testURL, geoURL) (GroupBenchmarkResult, error)`: параллельно тестирует всех участников пула, обновляет состояние задержек и доступности через `UpdateBatch`, сортирует результаты по скорости и запрашивает `geoURL` только для победившего `Leader`.
- `CheckLeaks(ctx) LeakCheckResult`: параллельно проверяет `direct` и активный прокси-outbound, выявляя совпадение выходных IP (`PotentialIPLeak`) и наличие IPv6 (`IPv6Direct`, `IPv6Proxy`).
- Наблюдаемость: `Snapshot() StatsSnapshot`, `RecentEvents(limit int)`, `SubscribeEvents(ctx)`, `CapturedExchanges(limit int)`, `VCRInteractions(ctx, limit int)`.

## Транспорты

### Базовые транспорты (`trectacore/transport`)

- **Ядро (`trectacore.CoreRegistry()`)**:
  - `direct`: прямой сокет-дайлер с `ssrf.Guard`, хуками `Control` / `PacketControl` и Linux-опциями `IP_BIND_ADDRESS_NO_PORT` / `IP_FREEBIND` при локальной привязке + `SO_REUSEPORT` (`ListenConfigWithReusePort`).
  - `block`: отклоняет соединения с ошибкой `ErrOutboundBlocked`.
  - `http` / `https`: HTTP `CONNECT` прокси-туннель (с опциональным TLS и Basic/Bearer аутентификацией).
  - `socks5`: SOCKS5 TCP `CONNECT` и UDP `ASSOCIATE`.
- **Пресеты (`presets.DefaultRegistry()`)**: добавляют встроенные транспорты обхода DPI и туннелирования:
  - `trojan`: Trojan поверх TLS или WebSocket (TCP и UDP клиент + сервер `trojan.RegisterInbound` с маскирующим fallback).
  - `vless`: VLESS v0 (TCP и UDP) с режимами `Transport`: `tcp` (алиас `raw`), `ws` (WebSocket) и `splithttp` (алиас `xhttp`, POST/GET стриминг), с опциональным TLS.
  - `shadowsocks` (алиас `ss`): SIP002 AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`).
  - `ssh`: мультиплексированный SSH-клиент с проверкой `known_hosts` и аутентификацией по ключу/паролю.
- **Оркестрация**:
  - `chain`: последовательная цепочка прокси через `OutboundConfig.Chain`.
  - `graph`: условный мульти-хоп DAG маршрутизации (`GraphConfig`, `GraphNodeConfig`).
  - `pool`: балансируемая группа апстримов (`PoolConfig`) со стратегиями `round-robin`, `least-latency`, `consistent-hash`, `sticky-session`, `select`, `url-test` и `fallback`, а также динамическим фильтром `GroupFilterConfig`.

### Расширенные транспорты (`trectacore/xtransports`)

Регистрируются через `xtransports.RegisterAll(reg)` (исходящие) и `xtransports.RegisterInboundAll(inReg)` (входящие):

- `vless-reality`: VLESS с REALITY и подменой отпечатка TLS через `uTLS` (`PublicKey`, `ShortID`, `Fingerprint`), а также серверный слушатель `xtransports/reality` (`reality.RegisterInbound`). При вызове `xtransports.RegisterAll` тип `vless` автоматически выбирает `vless-reality`, если задан `PublicKey` или `Fingerprint`.
- `ss2022`: Shadowsocks 2022 (методы `2022-blake3-*`) — клиент и сервер (`ss2022.RegisterInbound` с многопользовательским PSK и защитой UDP от replay-атак). При вызове `xtransports.RegisterAll` тип `shadowsocks`/`ss` автоматически маршрутизирует методы `2022-blake3-*` в `ss2022`.
- `wireguard`: WireGuard в пространстве пользователя поверх gVisor `netstack` с защитой от петель через `Control`.
- `masque`: HTTP/3 `CONNECT`, RFC 9298 `CONNECT-UDP` и RFC 9484 `CONNECT-IP` поверх QUIC (`quic-go`).

## Маршрутизация и безопасность

- **Режимы**: `rule` (по умолчанию), `global`, `direct` (`NormalizeMode`, `Engine.SetMode`).
- **Правила (`RouteConfig`)**: сопоставление по `Subjects`, `SubjectTags`, `Protocols`, `Networks`, `ExactDomains`, `DomainSuffix`, `DomainKeywords`, `DomainRegex`, `DestCIDRs`, `ClientCIDRs`, `Ports`, `PortRanges`, `Methods`, `URLRegex`, `PathPrefixes`, `Headers`, `QueryParams`, `ProcessNames`, `ProcessPaths`, а также логические комбинаторы `AllOf`, `AnyOf`, `Not`.
- **Группы правил и профили**:
  - `RouteGroupConfig`: именованные переключаемые наборы `RouteConfig` с общим `Outbound` по умолчанию.
  - `RuleProfileConfig`: переключаемые пресеты для `Mode`, `DefaultOutbound`, `EnabledGroups` и `GroupOutbounds`.
  - `(*Config).EffectiveRoutes()`: объединяет явные `Routes` и включённые `RouteGroups`, возвращая правила и имена исходных групп.
  - `(*Config).ApplyRuleProfile(profileName)`: применяет указанный `RuleProfileConfig` к `Config`.
- **Вложенные пулы (DAG)**: пулы могут ссылаться на другие пулы как на участников; `Config.Validate()` выполняет топологическую проверку на циклы (`validatePoolCycles`) и отклоняет циклические зависимости.
- **Zero-Trust политики (`SubjectConfig` / `router.SubjectPolicy` / `TargetPolicyEnforcer`)**: ограничения `AllowDomains`, `AllowPorts` и `AllowMethods` для конкретного `Subject`, проверяемые до маршрутизации, а также подключаемый `WithPolicyEnforcer` (`CheckTarget`, `ResolveEgressIP`).
- **Защита от SSRF (`SSRFConfig`)**: `DenyPrivateNetworks` (включено в `DefaultConfig()`), `AllowCIDRs`, `DenyCIDRs` и `DenyPorts`, применяемые через `ssrf.Guard.DialerControl()` и `ssrf.Guard.PacketControl()` после DNS-резолва (а также `HardenPublicServerConfig` / `inbound.HardenSSRFPolicy` для публичных серверов) для предотвращения DNS rebinding и доступа к внутренним сетям.

## TUN, MITM, VCR, Chaos и DNS

### TUN (`github.com/baibeicha/trectacore/tun`)

Проксирует пакеты ОС TUN через стек gVisor TCP/IP (`NewStack`) и `FakeIPPool` в `tun.Backend` (реализуется `Engine`).

- `NewRunner(cfg Config, backend Backend) (*Runner, error)`: открывает и настраивает TUN-интерфейс.
- `NewRunnerFromFD(fd int, cfg Config, backend Backend) (*Runner, error)`: оборачивает готовый файловый дескриптор TUN (например, из Android `VpnService`), пропуская настройку интерфейса, маршрутов и DNS на уровне ОС.
- **Linux Netlink**: настраивает состояние линка, IPv4-адрес, маршруты и DNS (`systemd-resolved` или `/etc/resolv.conf`) напрямую через сокеты `AF_NETLINK` (`NETLINK_ROUTE`). `tun.Diagnose()` проверяет `/dev/net/tun`, `CAP_NET_ADMIN`, `ip`, наличие бинарника в `sudo` PATH и права на запись DNS.
- **Windows Wintun**: находит `wintun.dll` (`FindWintunDLL`) либо скачивает и проверяет по SHA-256 официальный Wintun 0.14.1 (`EnsureWintunDLL`, `InstallWintun`).

### MITM (`trectacore/mitm`)

Генерация листовых TLS-сертификатов на лету, выпуск per-tenant промежуточных CA (`CA.CertForTenantHost`) и перехват `CONNECT` (`MITMConfig`, `mitm.CA`, `mitm.Interceptor`) с поддержкой `BypassDomains`, `BypassSuffixes`, `MaxCaptureBytes`, потоковых хуков тела (`WrapRequestBody`, `WrapResponseBody`) и кольцевого буфера обменов (`Engine.CapturedExchanges`, `Engine.CaptureByID`).

### VCR (`trectacore/vcr`)

Запись HTTP-трафика и детерминированное воспроизведение (`VCRConfig` с режимами `off`, `record`, `replay`, `auto`), постоянное JSON-хранилище (`DBPath` / `JSONPath`), подключение внешнего `vcr.Store` (`WithVCRStore`), обёртка редактирования секретов (`vcr.RedactingStore`) и экспорт в cURL / HAR 1.2.

### Chaos (`trectacore/chaos`)

Middleware для инъекции сбоев (`chaos.Policy`, `chaos.Rule`) на уровне `http.RoundTripper` и `transport.Dialer`: джиттер задержек, сброс запросов/соединений (`ErrInjectedDrop`), инъекция HTTP-ошибок, ограничение частоты запросов по token-bucket (`ErrRateLimited`) и троттлинг пропускной способности.

### DNS (`trectacore/dns`)

Резолвер `SplitResolver` на базе стандартной библиотеки (`DNSConfig`, `DNSRuleConfig`) с поддержкой UDP, TCP, DoT, DoH (RFC 8484 POST/GET) и системного резолвера, маршрутизацией по суффиксу домена, ограниченным LRU- и negative-кэшем (`MinTTL`/`MaxTTL`/`NegativeTTL`/`MaxCacheEntries`), квотами на домен (`PerDomainMaxQueries`/`PerDomainWindow`), хуком `OnResolvedIP` и дедупликацией запросов через singleflight.

## Лицензия

[Apache License 2.0](LICENSE)
