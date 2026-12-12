# Пакет `trectacore`

`import "github.com/baibeicha/trectacore"`

Пакет `trectacore` — корневой движок оркестрации, объединяющий входящие слушатели (`inbound`), маршрутизацию (`router`), исходящие транспорты (`transport`, `xtransports`), пулы прокси (`pool`), split-DNS (`dns`), GeoIP/GeoSite (`geo`), защиту от SSRF (`ssrf`), перехват MITM (`mitm`), запись/воспроизведение VCR (`vcr`), внедрение сбоев (`chaos`) и режим TUN (`tun`).

## Типы конфигурации (`config.go`)

- `Config`: Корневая конфигурация движка (`Version`, `Mode`, `Listeners`, `ControlAPIAddr`, `Egress`, `DNS`, `Geo`, `SSRF`, `Chaos`, `VCR`, `MITM`, `TUN`, `SysProxy`, `Subjects`, `Outbounds`, `Routes`, `RouteGroups`, `RuleProfiles`, `ActiveRuleProfile`, `DefaultOutbound`, `RingBufferSize`, `DialTimeout`, `IdleTimeout`, `LatencyTest`, `Subscriptions`).
- `DefaultConfig() *Config`: Возвращает базовую конфигурацию по умолчанию.
- `(*Config).Validate() error`: Проверяет все секции конфигурации, циклы в пулах и спецификации транспортов.
- `(*Config).EffectiveRoutes() ([]RouteConfig, []string)`: Возвращает активные маршруты с учётом включённых `RouteGroups`.
- `(*Config).ApplyRuleProfile(profileName string) error`: Применяет именованный профиль правил.
- `NormalizeMode(mode string) (string, error)`: Нормализует режим маршрутизации (`"rule"`, `"global"`, `"direct"`).

Вспомогательные структуры конфигурации: `GeoConfig`, `LatencyConfig`, `SubscriptionConfig`, `VCRConfig`, `MITMConfig`, `TUNConfig`, `SysProxyConfig`, `DNSConfig`, `DNSRuleConfig`, `ListenerConfig`, `ListenerAuthConfig`, `ListenerUserConfig`, `ListenerTLSConfig`, `ACMEConfig`, `RealityConfig`, `FallbackConfig`, `ListenerTransportConfig`, `RateLimitConfig`, `EgressServiceConfig`, `EgressConfig`, `SSRFConfig`, `SubjectConfig`, `OutboundConfig`, `GraphConfig`, `GraphNodeConfig`, `PortRangeConfig`, `GroupFilterConfig`, `PoolConfig`, `RouteConfig`, `RouteGroupConfig`, `RuleProfileConfig`, `MatchRule`.

## Защита конфигурации (`hardening.go`)

- `HasPublicListeners(cfg *Config) bool`: Проверяет, объявлены ли в `cfg` интернет-ориентированные типы слушателей (`vless-reality`, `reality`, `trojan`, `ss2022`, `https-proxy`, `https`, `2022-blake3-*`).
- `HardenPublicServerConfig(cfg *Config) error`: Применяет строгие настройки SSRF для публичных серверов (через `inbound.HardenSSRFPolicy`) и отключает `TrustProxyHdrs` на публичных слушателях.

## Движок (`engine.go`)

### Реестры и опции

- `CoreRegistry() *transport.Registry`: Возвращает `transport.Registry` с базовыми транспортами (`direct`, `block`, `http`, `https`, `socks5`).
- `CoreInboundRegistry() *inbound.Registry`: Возвращает `inbound.Registry` с базовыми слушателями (`mixed`, `http`, `https-proxy`, `https`).
- `DefaultRegistry() *transport.Registry`: Делегирует в `CoreRegistry()`. Для полного набора DPI-транспортов используйте `presets.DefaultRegistry()`.
- `DefaultInboundRegistry() *inbound.Registry`: Делегирует в `CoreInboundRegistry()`. Для полного набора слушателей используйте `presets.DefaultInboundRegistry()`.
- `ProcessLookupFunc`: `func(remote, local netip.AddrPort, network string) (router.ProcessInfo, bool)`
- `TargetPolicyEnforcer`: Интерфейс с методами `CheckTarget(ctx context.Context, subj pipeline.Subject, network, host string, port uint16) error` и `ResolveEgressIP(ctx context.Context, subj pipeline.Subject) (netip.Addr, bool)`.

Конструкторы `Option`:
- `WithTransportRegistry(reg *transport.Registry) Option`: Передаёт пользовательский `transport.Registry` (по умолчанию `CoreRegistry()`).
- `WithInboundRegistry(reg *inbound.Registry) Option`: Передаёт пользовательский `inbound.Registry` (по умолчанию `CoreInboundRegistry()`).
- `WithVCRStore(store vcr.Store) Option`: Передаёт пользовательский `vcr.Store`.
- `WithMITMCA(ca *mitm.CA) Option`: Подключает in-memory Root CA для перехвата MITM TLS.
- `WithGeoMatcher(m geo.Matcher) Option`: Подключает пользовательский `geo.Matcher`.
- `WithProcessLookup(fn ProcessLookupFunc) Option`: Настраивает определение процесса ОС для локальных соединений.
- `WithPolicyEnforcer(enforcer TargetPolicyEnforcer) Option`: Подключает `TargetPolicyEnforcer` для проверки целевых адресов и выбора egress IP на уровне субъекта.

### `Engine`

- `New(cfg *Config, opts ...Option) (*Engine, error)`: Создаёт и валидирует новый `Engine`.
- `(*Engine).ListenAndServe(ctx context.Context) error`: Запускает все настроенные входящие слушатели и блокируется до отмены `ctx` или ошибки.
- `(*Engine).Serve(ln net.Listener) error`: Запускает слушатель `mixed` на `ln`.
- `(*Engine).ServeListener(cfg ListenerConfig, ln net.Listener) error`: Запускает конкретный `ListenerConfig` на `ln` через настроенный `inbound.Registry`.
- `(*Engine).Shutdown(ctx context.Context) error`: Корректно останавливает движок, слушатели и активные туннели.
- `(*Engine).Reload(cfg *Config) error`: Горячая перезагрузка конфигурации и слушателей без разрыва активных соединений.
- `(*Engine).TunnelRegistry() *inbound.TunnelRegistry`: Возвращает активный `TunnelRegistry`.
- `(*Engine).RevokeTenant(tenantID, host string) int`: Немедленно закрывает активные туннели, соответствующие `tenantID` и/или `host`.
- `(*Engine).Mode() string` / `(*Engine).SetMode(mode string) error`: Получение и установка режима маршрутизации (`"rule"`, `"global"`, `"direct"`).
- `(*Engine).SetGroupSelected(groupName, memberName string) error` / `(*Engine).GroupStatuses() map[string]pool.PoolStatus`: Управление выбором участников пула и получение статусов.
- `(*Engine).ExplainRoute(in router.Input) RouteExplanation`: Вычисляет авторизацию и маршрут без открытия исходящего соединения.
- `(*Engine).SubscribeEvents(ctx context.Context) <-chan pipeline.TrafficEvent`: Подписка на поток `TrafficEvent`.
- `(*Engine).RecentEvents(limit int) []pipeline.TrafficEvent`: Возвращает последние события из кольцевого буфера.
- `(*Engine).Snapshot() StatsSnapshot`: Возвращает lock-free счётчики рантайма.
- `(*Engine).CapturedExchanges(limit int) []mitm.Exchange` / `(*Engine).CaptureByID(id string) (mitm.Exchange, bool)`: Просмотр захваченных MITM-обменов.
- `(*Engine).VCRInteractions(ctx context.Context, limit int) ([]vcr.Interaction, error)`: Список записанных VCR-взаимодействий.
- `(*Engine).Dialer(opts ...DialOption) *Dialer` / `(*Engine).RoundTripper(opts ...ClientOption) http.RoundTripper`
- `(*Engine).DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)`
- `(*Engine).DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)`
- `(*Engine).DialTargetPacket(ctx context.Context, subj pipeline.Subject, addr string) (net.PacketConn, error)`
- `(*Engine).ServeHTTP(w http.ResponseWriter, r *http.Request)`
- `(*Engine).ListenerAddrs() []string` / `(*Engine).DNSResolver() dns.Resolver` / `(*Engine).SetBypassIfIndex(idx uint32)`

### Функции контекста

- `WithContextSubject(ctx context.Context, subj pipeline.Subject) context.Context`
- `SubjectFromContext(ctx context.Context) (pipeline.Subject, bool)`

## Зондирование и диагностика (`probe.go`)

- `ProbeResult`: Результат проверки задержки, HTTP-статуса и GeoIP/выходного IP.
- `GroupBenchmarkResult`: Агрегированные результаты бенчмарка группы/пула прокси.
- `LeakCheckResult`: Результат проверки утечек DNS/IP.
- `(*Engine).ProbeOutbound(ctx context.Context, outboundName, testURL, geoURL string) ProbeResult`
- `ProbeOutboundConfig(ctx context.Context, reg *transport.Registry, ob OutboundConfig, testURL, geoURL string) ProbeResult`
- `(*Engine).BenchmarkOutbounds(ctx context.Context, testURL string) []ProbeResult`
- `(*Engine).BenchmarkGroup(ctx context.Context, groupName, testURL, geoURL string) (GroupBenchmarkResult, error)`
- `(*Engine).CheckLeaks(ctx context.Context) LeakCheckResult`
