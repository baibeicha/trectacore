# Пакет `transport/ssh`

`import "github.com/baibeicha/trectacore/transport/ssh"`

Пакет `ssh` реализует исходящий SSH-туннель `transport.Dialer` с переиспользованием мультиплексированной сессии `*ssh.Client`, singleflight-переподключением, периодическими keepalive, аутентификацией по ключу/паролю и проверкой `known_hosts`.

## Типы

### `Config`

```go
type Config struct {
	Addr               string
	Username           string
	Password           string
	PrivateKey         string
	Passphrase         string
	KnownHosts         string
	InsecureSkipVerify bool
	Timeout            time.Duration
	KeepAlive          time.Duration
	LocalAddr          string
	Guard              *ssrf.Guard
	Control            func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
	BaseDialer         transport.Dialer
}
```

Конфигурирует SSH `Dialer`.

### `Dialer`

```go
type Dialer struct {
	// unexported fields
}
```

Устанавливает исходящие TCP-соединения через SSH-сервер, мультиплексируя потоки поверх общего `*ssh.Client`.

- `New(cfg Config) (*Dialer, error)`
- `NewFromSpec(spec transport.Spec) (*Dialer, error)`
- `(*Dialer).DialContext(ctx context.Context, network, addr string) (net.Conn, error)`
- `(*Dialer).Close() error`

## Функции

### `Register`

```go
func Register(reg *transport.Registry)
```

Регистрирует фабрику `"ssh"` в `reg`.
