# Пакет `trectacore`

`import "github.com/baibeicha/trectacore"`

Пакет `trectacore` — корневой движок оркестрации, объединяющий входящие слушатели (`inbound`), маршрутизацию (`router`), исходящие транспорты (`transport`, `xtransports`), пулы прокси (`pool`), split-DNS (`dns`), GeoIP/GeoSite (`geo`), защиту от SSRF (`ssrf`), перехват MITM (`mitm`), запись/воспроизведение VCR (`vcr`), внедрение сбоев (`chaos`) и режим TUN (`tun`).

## Типы конфигурации (`config.go`)

- `Config`: Корневая конфигурация движка (`Mode`, `RuleProfile`, `RuleProfiles`, `Listen`, `SSRF`, `DNS`, `Geo`, `Latency`, `Subscriptions`, `VCR`, `MITM`, `TUN`, `SysProxy`, `Chaos`, `Subjects`, `Outbounds`, `Pools`, `Routes`, `RouteGroups`, `Graph`, `EventBufferSize`, `MITMCaptureLimit`).
- `DefaultConfig() *Config`: Возвращает базовую конфигурацию по умолчанию.
- `(*Config).Validate() error`: Проверяет все секции конфигурации, циклы в пулах и спецификации транспортов.
- `(*Config).EffectiveRoutes() ([]RouteConfig, []string)`: Возвращает активные маршруты с учётом включённых `RouteGroups`.
- `(*Config).ApplyRuleProfile(profileName string) error`: Применяет именованный профиль правил.
- `NormalizeMode(mode string) (string, error)`: Нормализует режим маршрутизации (`"rule"`, `"global"`, `"direct"`).

Вспомогательные структуры конфигурации: `GeoConfig`, `LatencyConfig`, `SubscriptionConfig`, `VCRConfig`, `MITMConfig`, `TUNConfig`, `SysProxyConfig`, `DNSConfig`, `DNSRuleConfig`, `ListenerConfig`, `SSRFConfig`, `SubjectConfig`, `OutboundConfig`, `GraphConfig`, `GraphNodeConfig`, `PortRangeConfig`, `GroupFilterConfig`, `PoolConfig`, `RouteConfig`, `RouteGroupConfig`, `RuleProfileConfig`, `MatchRule`.

## Движок (`engine.go`)

### `Option`

- `WithTransportRegistry(reg *transport.Registry) Option`: Передаёт пользовательский `transport.Registry`.
- `WithVCRStore(store vcr.Store) Option`: Передаёт пользовательский `vcr.Store`.

### `Engine`

- `New(cfg *Config, opts ...Option) (*Engine, error)`: Создаёт и валидирует новый `Engine`.
- `(*Engine).Start(ctx context.Context) error`: Запускает слушатели, TUN-раннер (если включён) и фоновые проверки задержки.
- `(*Engine).Shutdown(ctx context.Context) error`: Корректно останавливает движок.
- `(*Engine).Reload(cfg *Config) error`: Горячая перезагрузка конфигурации без разрыва активных слушателей.
- `(*Engine).SubscribeEvents(ctx context.Context, bufSize int) <-chan pipeline.TrafficEvent`: Подписка на поток `TrafficEvent`.
- `(*Engine).RecentEvents(limit int) []pipeline.TrafficEvent`: Возвращает последние события из кольцевого буфера.
- `(*Engine).DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)`
- `(*Engine).DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)`
- `(*Engine).ServeHTTP(w http.ResponseWriter, r *http.Request)`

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
