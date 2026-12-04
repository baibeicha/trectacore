# Пакет `transport/trojan`

`import "github.com/baibeicha/trectacore/transport/trojan"`

Пакет `trojan` реализует исходящий прокси-транспорт Trojan с поддержкой Trojan-over-TLS, опционального WebSocket-фрейминга, ретрансляции UDP-over-TLS и цепочек `DialOnConn`.

## Типы

### `Config`

```go
type Config struct {
	Addr               string
	Password           string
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

Конфигурирует Trojan `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Устанавливает исходящие TCP и UDP соединения через сервер Trojan. Реализует `transport.PacketDialer`.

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

Регистрирует фабрику `"trojan"` в `reg`.
