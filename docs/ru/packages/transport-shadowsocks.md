# Пакет `transport/shadowsocks`

`import "github.com/baibeicha/trectacore/transport/shadowsocks"`

Пакет `shadowsocks` реализует исходящий транспорт Shadowsocks SIP002 AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) с поддержкой TCP (`DialContext`, `DialOnConn`) и UDP (`DialPacket`).

## Типы

### `Config`

```go
type Config struct {
	Addr          string
	Method        string
	Password      string
	LocalAddr     string
	Timeout       time.Duration
	Guard         *ssrf.Guard
	Control       func(network, address string, c syscall.RawConn) error
	PacketControl func(network, address string, c syscall.RawConn) error
	Resolver      dns.Resolver
	BaseDialer    transport.Dialer
}
```

Конфигурирует Shadowsocks `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Устанавливает исходящие TCP и UDP соединения через сервер Shadowsocks. Реализует `transport.PacketDialer`.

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

Регистрирует фабрики `"shadowsocks"` и `"ss"` в `reg`.
