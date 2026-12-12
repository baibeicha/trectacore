# Package `trectacore`

`import "github.com/baibeicha/trectacore"`

Package `trectacore` is the root orchestration engine tying together inbound listeners (`inbound`), routing (`router`), outbound transports (`transport`, `xtransports`), proxy pools (`pool`), split-DNS (`dns`), GeoIP/GeoSite (`geo`), SSRF protection (`ssrf`), MITM interception (`mitm`), VCR recording/replay (`vcr`), fault injection (`chaos`), and TUN mode (`tun`).

## Configuration Types (`config.go`)

- `Config`: Top-level engine configuration (`Version`, `Mode`, `Listeners`, `ControlAPIAddr`, `Egress`, `DNS`, `Geo`, `SSRF`, `Chaos`, `VCR`, `MITM`, `TUN`, `SysProxy`, `Subjects`, `Outbounds`, `Routes`, `RouteGroups`, `RuleProfiles`, `ActiveRuleProfile`, `DefaultOutbound`, `RingBufferSize`, `DialTimeout`, `IdleTimeout`, `LatencyTest`, `Subscriptions`).
- `DefaultConfig() *Config`: Returns a sensible baseline configuration.
- `(*Config).Validate() error`: Validates all configuration sections, detects pool cycles, and checks transport specs.
- `(*Config).EffectiveRoutes() ([]RouteConfig, []string)`: Resolves active routes including enabled `RouteGroups`.
- `(*Config).ApplyRuleProfile(profileName string) error`: Applies a named rule profile.
- `NormalizeMode(mode string) (string, error)`: Normalizes routing mode (`"rule"`, `"global"`, `"direct"`).

Supporting config structs: `GeoConfig`, `LatencyConfig`, `SubscriptionConfig`, `VCRConfig`, `MITMConfig`, `TUNConfig`, `SysProxyConfig`, `DNSConfig`, `DNSRuleConfig`, `ListenerConfig`, `ListenerAuthConfig`, `ListenerUserConfig`, `ListenerTLSConfig`, `ACMEConfig`, `RealityConfig`, `FallbackConfig`, `ListenerTransportConfig`, `RateLimitConfig`, `EgressServiceConfig`, `EgressConfig`, `SSRFConfig`, `SubjectConfig`, `OutboundConfig`, `GraphConfig`, `GraphNodeConfig`, `PortRangeConfig`, `GroupFilterConfig`, `PoolConfig`, `RouteConfig`, `RouteGroupConfig`, `RuleProfileConfig`, `MatchRule`.

## Hardening (`hardening.go`)

- `HasPublicListeners(cfg *Config) bool`: Reports whether `cfg` declares any internet-facing listener type (`vless-reality`, `reality`, `trojan`, `ss2022`, `https-proxy`, `https`, `2022-blake3-*`).
- `HardenPublicServerConfig(cfg *Config) error`: Enforces public-VPS SSRF defaults (via `inbound.HardenSSRFPolicy`) and disables `TrustProxyHdrs` on public listeners.

## Engine (`engine.go`)

### Registries & Options

- `CoreRegistry() *transport.Registry`: Returns a `transport.Registry` with the core transports (`direct`, `block`, `http`, `https`, `socks5`).
- `CoreInboundRegistry() *inbound.Registry`: Returns an `inbound.Registry` with the core listeners (`mixed`, `http`, `https-proxy`, `https`).
- `DefaultRegistry() *transport.Registry`: Delegates to `CoreRegistry()`. For the full DPI transport set, use `presets.DefaultRegistry()`.
- `DefaultInboundRegistry() *inbound.Registry`: Delegates to `CoreInboundRegistry()`. For the full listener set, use `presets.DefaultInboundRegistry()`.
- `ProcessLookupFunc`: `func(remote, local netip.AddrPort, network string) (router.ProcessInfo, bool)`
- `TargetPolicyEnforcer`: Interface with `CheckTarget(ctx context.Context, subj pipeline.Subject, network, host string, port uint16) error` and `ResolveEgressIP(ctx context.Context, subj pipeline.Subject) (netip.Addr, bool)`.

`Option` constructors:
- `WithTransportRegistry(reg *transport.Registry) Option`: Overrides the transport registry (defaults to `CoreRegistry()`).
- `WithInboundRegistry(reg *inbound.Registry) Option`: Overrides the inbound listener registry (defaults to `CoreInboundRegistry()`).
- `WithVCRStore(store vcr.Store) Option`: Supplies a custom `vcr.Store`.
- `WithMITMCA(ca *mitm.CA) Option`: Injects an in-memory Root CA for MITM TLS interception.
- `WithGeoMatcher(m geo.Matcher) Option`: Injects a custom `geo.Matcher`.
- `WithProcessLookup(fn ProcessLookupFunc) Option`: Configures OS process attribution for local connections.
- `WithPolicyEnforcer(enforcer TargetPolicyEnforcer) Option`: Injects a `TargetPolicyEnforcer` for per-subject target checks and egress IP selection.

### `Engine`

- `New(cfg *Config, opts ...Option) (*Engine, error)`: Builds and validates a new `Engine`.
- `(*Engine).ListenAndServe(ctx context.Context) error`: Starts all configured inbound listeners and blocks until `ctx` is canceled or an error occurs.
- `(*Engine).Serve(ln net.Listener) error`: Serves a `mixed` listener on `ln`.
- `(*Engine).ServeListener(cfg ListenerConfig, ln net.Listener) error`: Serves a specific `ListenerConfig` on `ln` using the configured `inbound.Registry`.
- `(*Engine).Shutdown(ctx context.Context) error`: Gracefully shuts down the engine, listeners, and active tunnels.
- `(*Engine).Reload(cfg *Config) error`: Hot-reloads configuration and reconciles listeners without dropping active connections.
- `(*Engine).TunnelRegistry() *inbound.TunnelRegistry`: Returns the active `TunnelRegistry`.
- `(*Engine).RevokeTenant(tenantID, host string) int`: Immediately closes active tunnels matching `tenantID` and/or `host`.
- `(*Engine).Mode() string` / `(*Engine).SetMode(mode string) error`: Gets or sets the routing mode (`"rule"`, `"global"`, `"direct"`).
- `(*Engine).SetGroupSelected(groupName, memberName string) error` / `(*Engine).GroupStatuses() map[string]pool.PoolStatus`: Manages and inspects pool selections.
- `(*Engine).ExplainRoute(in router.Input) RouteExplanation`: Evaluates authorization and routing rules without opening an upstream connection.
- `(*Engine).SubscribeEvents(ctx context.Context) <-chan pipeline.TrafficEvent`: Subscribes to live `TrafficEvent`s.
- `(*Engine).RecentEvents(limit int) []pipeline.TrafficEvent`: Returns recent events from the ring buffer.
- `(*Engine).Snapshot() StatsSnapshot`: Returns lock-free runtime counters.
- `(*Engine).CapturedExchanges(limit int) []mitm.Exchange` / `(*Engine).CaptureByID(id string) (mitm.Exchange, bool)`: Inspects MITM captures.
- `(*Engine).VCRInteractions(ctx context.Context, limit int) ([]vcr.Interaction, error)`: Lists recorded VCR interactions.
- `(*Engine).Dialer(opts ...DialOption) *Dialer` / `(*Engine).RoundTripper(opts ...ClientOption) http.RoundTripper`
- `(*Engine).DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)`
- `(*Engine).DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)`
- `(*Engine).DialTargetPacket(ctx context.Context, subj pipeline.Subject, addr string) (net.PacketConn, error)`
- `(*Engine).ServeHTTP(w http.ResponseWriter, r *http.Request)`
- `(*Engine).ListenerAddrs() []string` / `(*Engine).DNSResolver() dns.Resolver` / `(*Engine).SetBypassIfIndex(idx uint32)`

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
