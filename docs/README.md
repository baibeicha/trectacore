# trectacore Documentation

[Русская версия](README.ru.md)

`trectacore` is a modular Go (1.27.5+) proxy, routing, and network-interception engine.

## Packages

- [trectacore (root)](en/packages/trectacore.md) — Core `Engine` (`CoreRegistry`, `CoreInboundRegistry`), configuration, hot-reload, hardening, and probing.
- [presets](en/packages/presets.md) — Full-featured `DefaultRegistry`, `DefaultInboundRegistry`, `WithProcessAttribution`, and `EngineOptions`.
- [chaos](en/packages/chaos.md) — Fault-injection middleware (latency, drops, HTTP errors, rate limiting, bandwidth throttling).
- [dns](en/packages/dns.md) — Split-DNS resolver (UDP, TCP, DoT, DoH) with bounded LRU + negative cache, per-domain budget, and singleflight.
- [geo](en/packages/geo.md) — GeoIP and GeoSite matching (MMDB, `.dat`, plain-text, built-in fallback).
- [inbound](en/packages/inbound.md) — Inbound `Registry`, `Mixed` multiplexer, `HTTPSProxy`, `TunnelRegistry`, SSRF hardening, and Linux `splice(2)`.
- [mitm](en/packages/mitm.md) — On-the-fly Root/Leaf/per-tenant CA, HTTP/HTTPS `CONNECT` TLS interception, and streaming body hooks.
- [pipeline](en/packages/pipeline.md) — Caller `Subject`, `RequestMeta`, `TrafficEvent`, `RingBuffer`, and `EventHub`.
- [pool](en/packages/pool.md) — Outbound load balancing, sticky sessions, EWMA latency, and quarantine.
- [process](en/packages/process.md) — CGO-free local socket-to-OS-process resolution (Linux & Windows).
- [router](en/packages/router.md) — Zero-trust egress policies, rule matching, and multi-hop DAG routing.
- [ssrf](en/packages/ssrf.md) — Post-DNS IP/port policy enforcement and `DialerControl` / `PacketControl` hooks.
- [transport](en/packages/transport.md) — `Dialer` / `PacketDialer` interfaces, `DirectDialer`, `BlockDialer`, `Registry`, and Linux socket options.
- [transport/chain](en/packages/transport-chain.md) — Multi-hop sequential proxy chaining.
- [transport/httpproxy](en/packages/transport-httpproxy.md) — Outbound HTTP/HTTPS `CONNECT` proxy dialer.
- [transport/socks5](en/packages/transport-socks5.md) — Outbound SOCKS5 TCP/UDP dialer.
- [transport/shadowsocks](en/packages/transport-shadowsocks.md) — Outbound Shadowsocks SIP002 AEAD dialer.
- [transport/ssh](en/packages/transport-ssh.md) — Outbound multiplexed SSH tunnel dialer.
- [transport/trojan](en/packages/transport-trojan.md) — Outbound Trojan-over-TLS/WS dialer.
- [transport/vless](en/packages/transport-vless.md) — Outbound VLESS v0 (TCP/TLS/WS/SplitHTTP) dialer.
- [vcr](en/packages/vcr.md) — HTTP recording, deterministic replay, `RedactingStore`, JSON storage, and cURL/HAR export.
- [tun](en/packages/tun.md) — WireGuard TUN runner, gVisor TCP/IP stack, FakeIP DNS, and OS route/DNS setup.
- [xtransports](en/packages/xtransports.md) — Extended transports (`wireguard`, `masque`, `vless-reality`, `ss2022`) and Phase 3 inbound servers.
