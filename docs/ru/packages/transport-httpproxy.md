# Пакет `transport/httpproxy`

`import "github.com/baibeicha/trectacore/transport/httpproxy"`

Пакет `httpproxy` реализует исходящий HTTP/HTTPS `CONNECT` прокси `transport.Dialer` с аутентификацией Basic/Bearer, опциональным TLS и поддержкой цепочек `DialOnConn`.

## Типы

### `Config`

```go
type Config struct {
	Addr      string
	Username  string
	Password  string
	Bearer    string
	UseTLS    bool
	TLSConfig *tls.Config
	LocalAddr string
	Timeout   time.Duration
	Guard     *ssrf.Guard
	Dialer    transport.Dialer
}
```

Конфигурирует диалер HTTP/HTTPS `CONNECT` прокси.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Устанавливает исходящие TCP-соединения через HTTP/HTTPS `CONNECT` прокси.

- `New(cfg Config) (*Dialer, error)`: Создаёт `Dialer` из `cfg`.
- `NewFromSpec(spec transport.Spec) (*Dialer, error)`: Создаёт `Dialer` из `transport.Spec`.
- `(*Dialer).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`: Подключается к `addr` через `CONNECT`.
- `(*Dialer).DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error)`: Выполняет `CONNECT` поверх существующего `conn`.

## Функции

### `Register`

```go
func Register(reg *transport.Registry)
```

Регистрирует фабрики `"http"` и `"https"` в `reg`.
