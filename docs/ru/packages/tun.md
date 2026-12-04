# Пакет `tun`

`import "github.com/baibeicha/trectacore/tun"`

Пакет `tun` реализует запуск TUN-устройства, стек TCP/IP в пространстве пользователя на базе gVisor (`Stack`), пул FakeIP (`FakeIPPool`), настройку маршрутов и DNS ОС (Linux netlink и Windows Wintun) и диагностические утилиты.

## Константы и переменные

- `WintunVersion = "0.14.1"`: Версия Wintun DLL для Windows.
- `ErrUnsupportedPlatform`: Возвращается на платформах без поддержки настройки TUN-устройства.

## Типы

### `Config`

```go
type Config struct {
	Name          string
	MTU           int
	Addr          string
	DNS           string
	TUNFD         int
	ExcludeCIDRs  []string
	BypassDomains []string
	FakeIPPrefix  string
	DNSFallback   dns.Resolver
	Subject       pipeline.Subject
}
```

Конфигурирует `Runner`.

### `Backend`

```go
type Backend interface {
	DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}
```

Интерфейс исходящего диалера, используемый `Stack` для пересылки перехваченных TCP-потоков и UDP-дейтаграмм.

### `TargetPacketBackend`

Опциональное расширение `Backend` для пакетных подключений с указанием цели (`DialTargetPacket`).

### `Runner`

```go
type Runner struct {
	// unexported fields
}
```

Управляет TUN-устройством WireGuard, настройкой маршрутов/адресов ОС, `FakeIPPool` и стеком gVisor `Stack`.

- `NewRunner(cfg Config, backend Backend) (*Runner, error)`
- `(*Runner).Start(ctx context.Context) error`
- `(*Runner).Close() error`

### `FakeIPConfig` / `FakeIPPool`

Управляет синтетическими IPv4-адресами (по умолчанию `198.18.0.0/15`) для перехваченных DNS-запросов с LRU-вытеснением и поддержкой обхода доменов.

- `NewFakeIPPool(cfg FakeIPConfig) (*FakeIPPool, error)`
- `(*FakeIPPool).Prefix() netip.Prefix`
- `(*FakeIPPool).Contains(ip netip.Addr) bool`
- `(*FakeIPPool).LookupDomain(ip netip.Addr) (string, bool)`
- `(*FakeIPPool).Allocate(domain string) (netip.Addr, error)`
- `(*FakeIPPool).IsBypassed(domain string) bool`
- `(*FakeIPPool).HandleDNSQuery(ctx context.Context, query []byte, fallback dns.Resolver) ([]byte, error)`

### `Stack`

Стек TCP/IP gVisor в пространстве пользователя для перехвата TCP, UDP и FakeIP DNS.

### `Diagnostic`

Отчёт диагностики сети/TUN, возвращаемый функцией `Diagnose()`.

## Функции

- `Diagnose() Diagnostic`: Проверяет готовность TUN и состояние маршрутизации ОС.
- `FindWintunDLL() (string, bool)`: Ищет `wintun.dll` в Windows.
- `EnsureWintunDLL(ctx context.Context) (string, error)`: Гарантирует наличие `wintun.dll` в Windows.
- `InstallWintun(ctx context.Context, opts WintunOptions) (string, error)`: Скачивает и проверяет `wintun.dll` в Windows.
