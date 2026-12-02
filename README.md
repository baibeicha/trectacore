# trectacore

Независимое сетевое ядро и Go-библиотека (`Apache-2.0`) для маршрутизации, защиты исходящего трафика (SSRF Guard, Zero-Trust Allowlist), пулов апстримов и встраиваемых прокси-серверов.

## Основные возможности

- **Единый `Engine`:** работает как *in-process* (`http.RoundTripper`, `Dialer.DialContext`, `DialTargetPacket`) для Go-микросервисов, так и как встраиваемый прокси-сервер (`HTTP/HTTPS`, `SOCKS5` TCP/UDP, `Mixed`, `TUN`, `NewRunnerFromFD` для Android/mobile `VpnService`).
- **Атомарный Hot-Reload и graceful drain:** обновление правил, политик и пулов через `atomic.Pointer` с корректным закрытием stateful-транспортов (`io.Closer`).
- **SSRF Guard & Anti-Loop:** проверка IP на уровне `net.Dialer.Control` и `PacketControl` (после DNS-резолва) с защитой от DNS rebinding и петель TUN.
- **Rule Router & Subject Policies:** маршрутизация по доменам, суффиксам, regex, процессам, портам, методам и идентификатору клиента (`Subject`), плюс `allow_domains`.
- **Транспорты ядра (`trectacore/transport`)**: `direct`, `block`, `http`, `https`, `socks5` (TCP+UDP), `trojan` (TLS/WS TCP+UDP), `vless` (TCP/TLS/WS/SplitHTTP), `shadowsocks` (SIP002 AEAD), `ssh` (multiplexed + `known_hosts`), `chain`, `graph`, `pool` (failover + sticky eviction + `DialPacket`).
- **Расширенные транспорты (`trectacore/xtransports`)**: `vless-reality` (`uTLS`), `ss2022` (`2022-blake3-*`), `wireguard` (`netstack` + anti-loop `Control`), `masque` (HTTP/3 `CONNECT`, RFC 9298 `CONNECT-UDP`, RFC 9484 `CONNECT-IP`).
- **MITM, VCR, Chaos, DNS:** перехват TLS (ALPN `http/1.1` / `h2`), запись/воспроизведение HAR/cURL, fault injection, Fake-IP и DoH/DoT/UDP DNS.
- **Observability:** `RingBuffer` последних событий (TCP/HTTP/UDP) и live-подписка `SubscribeEvents(ctx)`.

## Быстрый старт (Go-библиотека)

```go
reg := trectacore.DefaultRegistry()
// Опционально: подключить расширенные транспорты (WireGuard, REALITY, SS2022, MASQUE)
// xtransports.RegisterAll(reg)

cfg := trectacore.DefaultConfig()
engine, err := trectacore.New(cfg, trectacore.WithTransportRegistry(reg))
if err != nil {
	log.Fatal(err)
}
defer engine.Shutdown(context.Background())

client := &http.Client{
	Transport: engine.RoundTripper(),
}
```

## Лицензия

[Apache License 2.0](LICENSE)
