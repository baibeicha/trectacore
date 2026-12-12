# trectacore

[Русский](README.ru.md)

Embeddable Go network proxy and egress routing engine (`Apache-2.0`) supporting in-process integration (`http.RoundTripper`, `Dialer.DialContext`), standalone proxy listeners, atomic hot-reload, SSRF protection, and modular transports.

## Installation

Core module (Go 1.27.5+):

```bash
go get github.com/baibeicha/trectacore@v0.1.0-b.1
```

Optional sub-modules:

```bash
# TUN interface (gVisor netstack, Linux Netlink, Windows Wintun, Android FD)
go get github.com/baibeicha/trectacore/tun@v0.1.0-b.2

# Extended transports (VLESS REALITY, Shadowsocks 2022, WireGuard, MASQUE)
go get github.com/baibeicha/trectacore/xtransports@v0.1.0-b.2
```

## Quick Start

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
	xtransports.RegisterAll(reg) // optional: register extended transports

	inReg := presets.DefaultInboundRegistry()
	xtransports.RegisterInboundAll(inReg) // optional: register extended inbound servers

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

`Engine` is the central runtime component managing configuration state, routing, DNS, SSRF checks, outbound pools, listeners, and telemetry.

### In-Process and Listener Integration

- `New(cfg *Config, opts ...Option) (*Engine, error)`: validates `cfg` and initializes the engine using `CoreRegistry()` (`direct`, `block`, `http`/`https`, `socks5`) and `CoreInboundRegistry()` (`mixed`, `http`, `https-proxy`, `https`) by default. Options: `WithTransportRegistry`, `WithInboundRegistry`, `WithVCRStore`, `WithMITMCA`, `WithGeoMatcher`, `WithProcessLookup`, `WithPolicyEnforcer`.
- **Presets (`trectacore/presets`)**: optional full-featured registries and helpers (`DefaultRegistry` adding `trojan`, `vless`, `ssh`, `shadowsocks`/`ss`; `DefaultInboundRegistry` adding `trojan`; `WithProcessAttribution`; `EngineOptions`).
- `RoundTripper(opts ...ClientOption) http.RoundTripper`: returns an `http.RoundTripper` enforcing routing, SSRF guard, MITM/VCR/Chaos middleware, and outbound pools. Supports `WithClientSubject`.
- `Dialer(opts ...DialOption) *Dialer`: returns a dialer exposing `DialContext(ctx, network, addr)` (`WithDialSubject`, `WithContextSubject`).
- `DialTarget` / `DialPacket` / `DialTargetPacket`: direct connection and UDP packet dialing for a `pipeline.Subject`.
- `ListenAndServe(ctx)` / `Serve(ln)` / `ServeListener(cfg, ln)` / `ServeHTTP`: runs `mixed` (HTTP + SOCKS4/SOCKS5 TCP/UDP), `http`, `https-proxy`/`https` (HTTP/1.1 & HTTP/2 `CONNECT` with mTLS, ACME, and masquerade fallback), plus `trojan`, `vless-reality`, and `ss2022` inbound listeners with `TunnelRegistry` (`Engine.TunnelRegistry`, `Engine.RevokeTenant`) and Linux `splice(2)` zero-copy relay (`inbound.SpliceRelayChunked`).

### Lifecycle

- `Reload(cfg *Config) error`: validates `cfg` and atomically swaps the active `runtimeState` (`atomic.Pointer`). Closes idle HTTP transports and drains stateful `io.Closer` outbounds once `activeConns` reaches zero (with a 30s drain deadline).
- `Shutdown(ctx context.Context) error`: closes listeners and muxes, waits for active connections and draining states until `ctx` expires, and closes outbounds and owned VCR stores.

### Diagnostics and Probing

- `ExplainRoute(in router.Input) RouteExplanation`: evaluates authorization and routing rules without opening an upstream connection; reports `Allowed`, `DeniedReason`, `MatchedRuleIndex`, `MatchedRuleGroup`, `MatchedSource`, `TargetOutbound`, `ResolvedLeader`, `GraphHops`, and `PoolStatus`.
- `ProbeOutbound(ctx, outboundName, testURL, geoURL string) ProbeResult`: performs a one-shot HTTP GET through the named outbound to measure `LatencyMS` and optionally resolve exit IP/Geo metadata.
- `ProbeOutboundConfig(ctx, reg, ob, testURL, timeout) ProbeResult`: standalone probe against an `OutboundConfig` without a running `Engine`.
- `BenchmarkOutbounds(ctx, testURL) []ProbeResult`: concurrently probes all configured non-`block` outbounds.
- `BenchmarkGroup(ctx, groupName, testURL, geoURL) (GroupBenchmarkResult, error)`: concurrently probes all members of a pool, updates its latency/health state via `UpdateBatch`, sorts results fastest-first, and queries `geoURL` for the winning `Leader`.
- `CheckLeaks(ctx) LeakCheckResult`: probes `direct` and the active proxy outbound in parallel and flags matching exit IPs (`PotentialIPLeak`) and IPv6 presence (`IPv6Direct`, `IPv6Proxy`).
- Observability: `Snapshot() StatsSnapshot`, `RecentEvents(limit int)`, `SubscribeEvents(ctx)`, `CapturedExchanges(limit int)`, `VCRInteractions(ctx, limit int)`.

## Transports

### Core Transports (`trectacore/transport`)

- **Core (`trectacore.CoreRegistry()`)**:
  - `direct`: direct socket dialer with `ssrf.Guard`, `Control` / `PacketControl` hooks, and Linux `IP_BIND_ADDRESS_NO_PORT` / `IP_FREEBIND` local bind + `SO_REUSEPORT` (`ListenConfigWithReusePort`).
  - `block`: rejects connections with `ErrOutboundBlocked`.
  - `http` / `https`: HTTP `CONNECT` proxy tunnel (with optional TLS and Basic/Bearer auth).
  - `socks5`: SOCKS5 TCP `CONNECT` and UDP `ASSOCIATE`.
- **Presets (`presets.DefaultRegistry()`)**: adds built-in DPI-evasion and tunnel transports:
  - `trojan`: Trojan over TLS or WebSocket (TCP and UDP outbound + `trojan.RegisterInbound` server with masquerade fallback).
  - `vless`: VLESS v0 (TCP and UDP) supporting `Transport` modes `tcp` (alias `raw`), `ws` (WebSocket), and `splithttp` (alias `xhttp`, POST/GET streaming), with optional TLS.
  - `shadowsocks` (alias `ss`): SIP002 AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`).
  - `ssh`: multiplexed SSH client with `known_hosts` verification and key/passphrase/password auth.
- **Orchestration**:
  - `chain`: sequential multi-hop proxy chaining via `OutboundConfig.Chain`.
  - `graph`: conditional multi-hop routing DAG (`GraphConfig`, `GraphNodeConfig`).
  - `pool`: load-balanced and health-checked outbound group (`PoolConfig`) supporting strategies `round-robin`, `least-latency`, `consistent-hash`, `sticky-session`, `select`, `url-test`, and `fallback`, plus dynamic `GroupFilterConfig`.

### Extended Transports (`trectacore/xtransports`)

Registered via `xtransports.RegisterAll(reg)` (outbounds) and `xtransports.RegisterInboundAll(inReg)` (inbounds):

- `vless-reality`: VLESS with REALITY and `uTLS` fingerprint spoofing (`PublicKey`, `ShortID`, `Fingerprint`), plus `xtransports/reality` inbound server (`reality.RegisterInbound`). When `xtransports.RegisterAll` is used, `vless` automatically dispatches to `vless-reality` if `PublicKey` or `Fingerprint` is set.
- `ss2022`: Shadowsocks 2022 (`2022-blake3-*` methods) outbound and inbound server (`ss2022.RegisterInbound` with multi-user PSK and UDP replay protection). When `xtransports.RegisterAll` is used, `shadowsocks`/`ss` automatically dispatches `2022-blake3-*` methods to `ss2022`.
- `wireguard`: userspace WireGuard over gVisor `netstack` with anti-loop socket `Control`.
- `masque`: HTTP/3 `CONNECT`, RFC 9298 `CONNECT-UDP`, and RFC 9484 `CONNECT-IP` over QUIC (`quic-go`).

## Routing and Security

- **Modes**: `rule` (default), `global`, `direct` (`NormalizeMode`, `Engine.SetMode`).
- **Rules (`RouteConfig`)**: matches on `Subjects`, `SubjectTags`, `Protocols`, `Networks`, `ExactDomains`, `DomainSuffix`, `DomainKeywords`, `DomainRegex`, `DestCIDRs`, `ClientCIDRs`, `Ports`, `PortRanges`, `Methods`, `URLRegex`, `PathPrefixes`, `Headers`, `QueryParams`, `ProcessNames`, `ProcessPaths`, plus boolean combinators `AllOf`, `AnyOf`, `Not`.
- **Rule Groups and Profiles**:
  - `RouteGroupConfig`: toggleable named packs of `RouteConfig` sharing a default `Outbound`.
  - `RuleProfileConfig`: switchable presets controlling `Mode`, `DefaultOutbound`, `EnabledGroups`, and `GroupOutbounds`.
  - `(*Config).EffectiveRoutes()`: flattens explicit `Routes` followed by enabled `RouteGroups`, returning rules and source group names.
  - `(*Config).ApplyRuleProfile(profileName)`: applies a named `RuleProfileConfig` to the `Config`.
- **Nested Pool DAG**: pools can reference other pools as members; `Config.Validate()` performs topological cycle detection (`validatePoolCycles`) and rejects circular dependencies.
- **Zero-Trust Policies (`SubjectConfig` / `router.SubjectPolicy` / `TargetPolicyEnforcer`)**: per-caller `AllowDomains`, `AllowPorts`, and `AllowMethods` evaluated before routing, plus pluggable `WithPolicyEnforcer` (`CheckTarget`, `ResolveEgressIP`).
- **SSRF Protection (`SSRFConfig`)**: `DenyPrivateNetworks` (enabled in `DefaultConfig()`), `AllowCIDRs`, `DenyCIDRs`, and `DenyPorts` enforced via `ssrf.Guard.DialerControl()` and `ssrf.Guard.PacketControl()` after DNS resolution (plus `HardenPublicServerConfig` / `inbound.HardenSSRFPolicy` for public servers) to prevent DNS rebinding and internal network access.

## TUN, MITM, VCR, Chaos, and DNS

### TUN (`github.com/baibeicha/trectacore/tun`)

Bridges OS TUN packets through a gVisor TCP/IP stack (`NewStack`) and `FakeIPPool` to a `tun.Backend` (implemented by `Engine`).

- `NewRunner(cfg Config, backend Backend) (*Runner, error)`: opens and configures a TUN device.
- `NewRunnerFromFD(fd int, cfg Config, backend Backend) (*Runner, error)`: wraps an existing TUN file descriptor (e.g., Android `VpnService`), skipping OS interface/route/DNS setup.
- **Linux Netlink**: configures link state, IPv4 address, routes, and DNS (`systemd-resolved` or `/etc/resolv.conf`) directly via `AF_NETLINK` sockets (`NETLINK_ROUTE`). `tun.Diagnose()` inspects `/dev/net/tun`, `CAP_NET_ADMIN`, `ip`, `sudo` PATH, and DNS writability.
- **Windows Wintun**: locates `wintun.dll` (`FindWintunDLL`) or downloads and SHA-256 verifies official Wintun 0.14.1 (`EnsureWintunDLL`, `InstallWintun`).

### MITM (`trectacore/mitm`)

On-the-fly leaf TLS certificate generation, per-tenant intermediate CA minting (`CA.CertForTenantHost`), and `CONNECT` interception (`MITMConfig`, `mitm.CA`, `mitm.Interceptor`) with `BypassDomains`, `BypassSuffixes`, `MaxCaptureBytes`, streaming body hooks (`WrapRequestBody`, `WrapResponseBody`), and in-memory exchange capture (`Engine.CapturedExchanges`, `Engine.CaptureByID`).

### VCR (`trectacore/vcr`)

HTTP recording and deterministic offline replay (`VCRConfig` modes `off`, `record`, `replay`, `auto`), persistent JSON storage (`DBPath` / `JSONPath`), custom `vcr.Store` injection (`WithVCRStore`), secret-redacting wrapper (`vcr.RedactingStore`), and cURL / HAR 1.2 export.

### Chaos (`trectacore/chaos`)

Fault-injection middleware (`chaos.Policy`, `chaos.Rule`) for HTTP `RoundTripper` and `transport.Dialer`: latency jitter, connection/request drops (`ErrInjectedDrop`), HTTP error injection, token-bucket rate limiting (`ErrRateLimited`), and bandwidth throttling.

### DNS (`trectacore/dns`)

Pure-stdlib `SplitResolver` (`DNSConfig`, `DNSRuleConfig`) supporting UDP, TCP, DoT, DoH (RFC 8484 POST/GET), and system resolution, with domain-suffix routing, bounded LRU + negative TTL caching (`MinTTL`/`MaxTTL`/`NegativeTTL`/`MaxCacheEntries`), per-domain query budgets (`PerDomainMaxQueries`/`PerDomainWindow`), `OnResolvedIP` hook, and singleflight deduplication.

## License

[Apache License 2.0](LICENSE)
