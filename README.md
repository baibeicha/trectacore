# trectacore

Независимое сетевое ядро и Go-библиотека (`Apache-2.0`) для маршрутизации, защиты исходящего трафика (SSRF Guard, Zero-Trust Allowlist), пулов апстримов и встраиваемых прокси-серверов.

## Основные возможности (Фаза 1)

- **Единый `Engine`:** работает как *in-process* (`http.RoundTripper`, `Dialer.DialContext`) для Go-микросервисов, так и как встраиваемый прокси-сервер (`ListenAndServe` / `Serve`).
- **Атомарный Hot-Reload:** обновление правил, политик и пулов через `atomic.Pointer` без разрыва активных соединений.
- **SSRF Guard по умолчанию:** проверка IP на уровне `net.Dialer.Control` (после DNS-резолва) с защитой от DNS rebinding и IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
- **Rule Router & Subject Policies:** маршрутизация по доменам, портам, методам и идентификатору клиента (`Subject`), плюс `allow_domains`.
- **Пулы апстримов (`pool`):** стратегии `round-robin`, `least-latency`, `consistent-hash`, `sticky-session` и автоматический карантин (cooldown).
- **Observability:** `RingBuffer` последних событий и live-подписка `SubscribeEvents(ctx)`.

## Быстрый старт (Go-библиотека)

```go
cfg := trectacore.DefaultConfig()
engine, err := trectacore.New(cfg)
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
