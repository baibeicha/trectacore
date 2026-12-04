# Пакет `transport/vless`

`import "github.com/baibeicha/trectacore/transport/vless"`

Пакет `vless` реализует исходящий прокси-транспорт VLESS v0 с поддержкой TCP, TLS, WebSocket, SplitHTTP (потоковый POST/GET), UDP-фрейминга и цепочек `DialOnConn`.

## Типы

### `Config`

```go
type Config struct {
	Addr               string
	UUID               string
	Flow               string
	TLS                bool
	ServerName         string
	ALPN               []string
	InsecureSkipVerify bool
	Transport          string
	Path               string
	HostHeader         string
	Headers            map[string]string
	LocalAddr          string
	Timeout            time.Duration
	Guard              *ssrf.Guard
	Control            func(network, address string, c syscall.RawConn) error
	PacketControl      func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
	BaseDialer         transport.Dialer
}
```

Конфигурирует VLESS `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Устанавливает исходящие TCP и UDP соединения через сервер VLESS. Реализует `transport.PacketDialer`.

- `New(cfg Config) (*Dialer, error)`
- `NewFromSpec(spec transport.Spec) (*Dialer, error)`
- `(*Dialer).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`
- `(*Dialer).DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error)`
- `(*Dialer).DialPacket(ctx context.Context, addr string) (net.PacketConn, error)`

## Функции

### `Register`

```go
func Register(reg *transport.Registry)
```

Регистрирует фабрику `"vless"` в `reg`.
