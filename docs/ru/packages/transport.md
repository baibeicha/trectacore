# Пакет `transport`

`import "github.com/baibeicha/trectacore/transport"`

Пакет `transport` определяет интерфейсы подключаемых исходящих `Dialer`, встроенный прямой диалер с защитой от SSRF и реестр транспортов для модулей протоколов.

## Переменные

```go
var ErrBlocked = errors.New("transport: destination blocked by route")
```

Возвращается исходящим транспортом `"block"` (`BlockDialer`).

## Типы

### `Dialer`

```go
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}
```

Устанавливает исходящие TCP/UDP-соединения.

### `PacketDialer`

```go
type PacketDialer interface {
	DialPacket(ctx context.Context, addr string) (net.PacketConn, error)
}
```

Устанавливает исходящие UDP/пакетные ассоциации.

### `Spec`

```go
type Spec struct {
	Name               string
	Type               string
	Addr               string
	LocalAddr          string
	Username           string
	Password           string
	Bearer             string
	TLS                bool
	ServerName         string
	InsecureSkipVerify bool
	Timeout            time.Duration
	Guard              *ssrf.Guard
	Control            func(network, address string, c syscall.RawConn) error
	PacketControl      func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
	BaseDialer         Dialer

	Transport    string
	Path         string
	HostHeader   string
	Headers      map[string]string
	ALPN         []string
	Fingerprint  string
	Method       string
	UUID         string
	Flow         string
	PublicKey    string
	PrivateKey   string
	Passphrase   string
	PreSharedKey string
	ShortID      string
	KnownHosts   string
	Endpoint     string
	LocalIPs     []string
	DNSServers   []string
	MTU          int
	KeepAlive    time.Duration
	Options      map[string]any
}
```

Содержит универсальные параметры конфигурации, передаваемые фабрикам транспортов.

### `Factory`

```go
type Factory func(spec Spec) (Dialer, error)
```

Создаёт `Dialer` из `Spec`.

### `DirectDialer`

```go
type DirectDialer struct {
	// unexported fields
}
```

Устанавливает прямые соединения к целевым хостам с применением политик SSRF. На Linux при заданном `LocalAddr` устанавливает сокет-опции `IP_BIND_ADDRESS_NO_PORT` и `IP_FREEBIND` через `Control` для предотвращения исчерпания эфемерных портов и привязки к плавающим/нелокальным egress IP.

- `NewDirectDialer(spec Spec) (*DirectDialer, error)`
- `(*DirectDialer).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`
- `(*DirectDialer).DialPacket(ctx context.Context, addr string) (net.PacketConn, error)`

### `BlockDialer`

```go
type BlockDialer struct{}
```

Всегда возвращает `ErrBlocked`.

- `(BlockDialer).DialContext(context.Context, string, string) (net.Conn, error)`

### `Registry`

```go
type Registry struct {
	// unexported fields
}
```

Сопоставляет имена типов транспортов с функциями `Factory`.

- `NewRegistry() *Registry`: Создаёт реестр с предзарегистрированными `"direct"` и `"block"`.
- `(*Registry).Register(typ string, f Factory)`: Регистрирует фабрику транспорта под именем `typ`.
- `(*Registry).Build(spec Spec) (Dialer, error)`: Создаёт `Dialer` по `spec.Type`.

## Функции

### `ListenConfigWithReusePort`

```go
func ListenConfigWithReusePort() net.ListenConfig
```

Возвращает `net.ListenConfig` с включённым `SO_REUSEPORT` на Linux (на других платформах возвращает стандартный `net.ListenConfig`).
