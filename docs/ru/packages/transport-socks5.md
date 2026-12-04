# Пакет `transport/socks5`

`import "github.com/baibeicha/trectacore/transport/socks5"`

Пакет `socks5` реализует исходящий SOCKS5 (RFC 1928 / RFC 1929) `transport.Dialer` с поддержкой `NO AUTH`, `USER/PASS`, `CONNECT`, `UDP ASSOCIATE` и цепочек `DialOnConn`.

## Типы

### `Config`

```go
type Config struct {
	Addr      string
	Username  string
	Password  string
	LocalAddr string
	Timeout   time.Duration
	Guard     *ssrf.Guard
	Dialer    transport.Dialer
}
```

Конфигурирует SOCKS5 `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Устанавливает исходящие TCP и UDP соединения через SOCKS5 прокси. Реализует `transport.PacketDialer`.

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

Регистрирует фабрики `"socks5"` и `"socks"` в `reg`.
