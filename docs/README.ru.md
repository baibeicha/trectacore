# Документация trectacore

[English version](README.md)

`trectacore` — модульный Go-движок для проксирования, маршрутизации и перехвата сетевого трафика.

## Пакеты

- [trectacore (корень)](ru/packages/trectacore.md) — Основной `Engine`, конфигурация, горячая перезагрузка и зондирование.
- [chaos](ru/packages/chaos.md) — Middleware внедрения сбоев (задержки, обрывы, HTTP-ошибки, rate limit, троттлинг).
- [dns](ru/packages/dns.md) — Split-DNS резолвер (UDP, TCP, DoT, DoH) с TTL-кэшем и singleflight.
- [geo](ru/packages/geo.md) — Сопоставление GeoIP и GeoSite (MMDB, `.dat`, текстовые списки, встроенный fallback).
- [inbound](ru/packages/inbound.md) — Однопортовый мультиплексор (`Mixed`: HTTP/1.x, CONNECT, H2C, SOCKS4/4a, SOCKS5).
- [mitm](ru/packages/mitm.md) — Динамический Root/Leaf CA и перехват HTTP/HTTPS `CONNECT` TLS.
- [pipeline](ru/packages/pipeline.md) — `Subject`, `RequestMeta`, `TrafficEvent`, `RingBuffer` и `EventHub`.
- [pool](ru/packages/pool.md) — Балансировка нагрузки, sticky-сессии, EWMA-задержка и карантин.
- [process](ru/packages/process.md) — Определение процесса ОС по локальному сокету без CGO (Linux и Windows).
- [router](ru/packages/router.md) — Политики доступа zero-trust, правила маршрутизации и DAG-графы.
- [ssrf](ru/packages/ssrf.md) — Фильтрация IP после DNS и хук `net.Dialer.Control` против DNS-rebinding.
- [transport](ru/packages/transport.md) — Интерфейсы `Dialer` / `PacketDialer`, `DirectDialer`, `BlockDialer` и `Registry`.
- [transport/chain](ru/packages/transport-chain.md) — Последовательные цепочки прокси-хопов.
- [transport/httpproxy](ru/packages/transport-httpproxy.md) — Исходящий HTTP/HTTPS `CONNECT` прокси-диалер.
- [transport/socks5](ru/packages/transport-socks5.md) — Исходящий SOCKS5 TCP/UDP диалер.
- [transport/shadowsocks](ru/packages/transport-shadowsocks.md) — Исходящий Shadowsocks SIP002 AEAD диалер.
- [transport/ssh](ru/packages/transport-ssh.md) — Исходящий мультиплексированный SSH-туннель.
- [transport/trojan](ru/packages/transport-trojan.md) — Исходящий Trojan-over-TLS/WS диалер.
- [transport/vless](ru/packages/transport-vless.md) — Исходящий VLESS v0 (TCP/TLS/WS/SplitHTTP) диалер.
- [vcr](ru/packages/vcr.md) — Запись HTTP-трафика, воспроизведение, JSON-хранилище и экспорт cURL/HAR.
- [tun](ru/packages/tun.md) — TUN-раннер WireGuard, стек gVisor TCP/IP, FakeIP DNS и настройка маршрутов/DNS ОС.
- [xtransports](ru/packages/xtransports.md) — Расширенные транспорты второй фазы (`wireguard`, `masque`, `reality`, `ss2022`).
