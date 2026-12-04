# Package `trectacore`

`import "github.com/baibeicha/trectacore"`

Package `trectacore` is the root orchestration engine tying together inbound listeners (`inbound`), routing (`router`), outbound transports (`transport`, `xtransports`), proxy pools (`pool`), split-DNS (`dns`), GeoIP/GeoSite (`geo`), SSRF protection (`ssrf`), MITM interception (`mitm`), VCR recording/replay (`vcr`), fault injection (`chaos`), and TUN mode (`tun`).

## Configuration Types (`config.go`)

- `Config`: Top-level engine configuration (`Mode`, `RuleProfile`, `RuleProfiles`, `Listen`, `SSRF`, `DNS`, `Geo`, `Latency`, `Subscriptions`, `VCR`, `MITM`, `TUN`, `SysProxy`, `Chaos`, `Subjects`, `Outbounds`, `Pools`, `Routes`, `RouteGroups`, `Graph`, `EventBufferSize`, `MITMCaptureLimit`).
- `DefaultConfig() *Config`: Returns a sensible baseline configuration.
- `(*Config).Validate() error`: Validates all configuration sections, detects pool cycles, and checks transport specs.
- `(*Config).EffectiveRoutes() ([]RouteConfig, []string)`: Resolves active routes including enabled `RouteGroups`.
- `(*Config).ApplyRuleProfile(profileName string) error`: Applies a named rule profile.
- `NormalizeMode(mode string) (string, error)`: Normalizes routing mode (`"rule"`, `"global"`, `"direct"`).

Supporting config structs: `GeoConfig`, `LatencyConfig`, `SubscriptionConfig`, `VCRConfig`, `MITMConfig`, `TUNConfig`, `SysProxyConfig`, `DNSConfig`, `DNSRuleConfig`, `ListenerConfig`, `SSRFConfig`, `SubjectConfig`, `OutboundConfig`, `GraphConfig`, `GraphNodeConfig`, `PortRangeConfig`, `GroupFilterConfig`, `PoolConfig`, `RouteConfig`, `RouteGroupConfig`, `RuleProfileConfig`, `MatchRule`.

## Engine (`engine.go`)

### `Option`

- `WithTransportRegistry(reg *transport.Registry) Option`: Supplies a custom `transport.Registry`.
- `WithVCRStore(store vcr.Store) Option`: Supplies a custom `vcr.Store`.

### `Engine`

- `New(cfg *Config, opts ...Option) (*Engine, error)`: Builds and validates a new `Engine`.
- `(*Engine).Start(ctx context.Context) error`: Starts listeners, TUN runner (if enabled), and background latency probes.
- `(*Engine).Shutdown(ctx context.Context) error`: Gracefully shuts down the engine.
- `(*Engine).Reload(cfg *Config) error`: Hot-reloads configuration without dropping active listeners.
- `(*Engine).SubscribeEvents(ctx context.Context, bufSize int) <-chan pipeline.TrafficEvent`: Subscribes to live `TrafficEvent`s.
- `(*Engine).RecentEvents(limit int) []pipeline.TrafficEvent`: Returns recent events from the ring buffer.
- `(*Engine).DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)`
- `(*Engine).DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)`
- `(*Engine).ServeHTTP(w http.ResponseWriter, r *http.Request)`

### Context Helpers

- `WithContextSubject(ctx context.Context, subj pipeline.Subject) context.Context`
- `SubjectFromContext(ctx context.Context) (pipeline.Subject, bool)`

## Probing & Diagnostics (`probe.go`)

- `ProbeResult`: Latency, HTTP status, and GeoIP/exit IP result for a single outbound probe.
- `GroupBenchmarkResult`: Aggregated benchmark results for a proxy group/pool.
- `LeakCheckResult`: DNS/IP leak check result.
- `(*Engine).ProbeOutbound(ctx context.Context, outboundName, testURL, geoURL string) ProbeResult`
- `ProbeOutboundConfig(ctx context.Context, reg *transport.Registry, ob OutboundConfig, testURL, geoURL string) ProbeResult`
- `(*Engine).BenchmarkOutbounds(ctx context.Context, testURL string) []ProbeResult`
- `(*Engine).BenchmarkGroup(ctx context.Context, groupName, testURL, geoURL string) (GroupBenchmarkResult, error)`
- `(*Engine).CheckLeaks(ctx context.Context) LeakCheckResult`
