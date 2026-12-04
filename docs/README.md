# trectacore Documentation

[Русская версия](README.ru.md)

`trectacore` is a modular Go proxy, routing, and network-interception engine.

## Packages

- [trectacore (root)](en/packages/trectacore.md) — Core `Engine`, configuration, hot-reload, and probing.
- [chaos](en/packages/chaos.md) — Fault-injection middleware (latency, drops, HTTP errors, rate limiting, bandwidth throttling).
- [dns](en/packages/dns.md) — Split-DNS resolver (UDP, TCP, DoT, DoH) with TTL cache and singleflight.
- [geo](en/packages/geo.md) — GeoIP and GeoSite matching (MMDB, `.dat`, plain-text, built-in fallback).
- [inbound](en/packages/inbound.md) — One-port protocol multiplexer (`Mixed`: HTTP/1.x, CONNECT, H2C, SOCKS4/4a, SOCKS5).
- [mitm](en/packages/mitm.md) — On-the-fly Root/Leaf CA and HTTP/HTTPS `CONNECT` TLS interception.
- [pipeline](en/packages/pipeline.md) — Caller `Subject`, `RequestMeta`, `TrafficEvent`, `RingBuffer`, and `EventHub`.
- [pool](en/packages/pool.md) — Outbound load balancing, sticky sessions, EWMA latency, and quarantine.
- [process](en/packages/process.md) — CGO-free local socket-to-OS-process resolution (Linux & Windows).
- [router](en/packages/router.md) — Zero-trust egress policies, rule matching, and multi-hop DAG routing.
- [ssrf](en/packages/ssrf.md) — Post-DNS IP policy enforcement and `net.Dialer.Control` anti-rebinding hook.
- [transport](en/packages/transport.md) — `Dialer` / `PacketDialer` interfaces, `DirectDialer`, `BlockDialer`, and `Registry`.
- [transport/chain](en/packages/transport-chain.md) — Multi-hop sequential proxy chaining.
- [transport/httpproxy](en/packages/transport-httpproxy.md) — Outbound HTTP/HTTPS `CONNECT` proxy dialer.
- [transport/socks5](en/packages/transport-socks5.md) — Outbound SOCKS5 TCP/UDP dialer.
- [transport/shadowsocks](en/packages/transport-shadowsocks.md) — Outbound Shadowsocks SIP002 AEAD dialer.
- [transport/ssh](en/packages/transport-ssh.md) — Outbound multiplexed SSH tunnel dialer.
- [transport/trojan](en/packages/transport-trojan.md) — Outbound Trojan-over-TLS/WS dialer.
- [transport/vless](en/packages/transport-vless.md) — Outbound VLESS v0 (TCP/TLS/WS/SplitHTTP) dialer.
- [vcr](en/packages/vcr.md) — HTTP recording, deterministic replay, JSON storage, and cURL/HAR export.
- [tun](en/packages/tun.md) — WireGuard TUN runner, gVisor TCP/IP stack, FakeIP DNS, and OS route/DNS setup.
- [xtransports](en/packages/xtransports.md) — Extended Phase 2 transports (`wireguard`, `masque`, `reality`, `ss2022`).
