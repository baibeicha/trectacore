# Пакет `inbound`

`import "github.com/baibeicha/trectacore/inbound"`

Пакет `inbound` реализует реестр входящих слушателей `Registry`, однопортовый мультиплексор протоколов (`Mixed`: HTTP/1.x, HTTP CONNECT, H2C, SOCKS4/4a, SOCKS5 TCP CONNECT и UDP ASSOCIATE), TLS-терминирующий `HTTPSProxy` (HTTP/1.1 и HTTP/2 `CONNECT` с mTLS, ACME и маскирующим fallback), `TunnelRegistry` для плавного дренирования и отзыва туннелей арендаторов, SSRF-hardening для публичных серверов и zero-copy релей `splice(2)` на Linux.

## Переменные

```go
var (
	ErrUnsupportedProtocol = errors.New("inbound: unsupported protocol")
	ErrNilBackend          = errors.New("inbound: nil backend")
)
```

- `ErrUnsupportedProtocol`: Возвращается, если входящее соединение не соответствует ни одному поддерживаемому протоколу.
- `ErrNilBackend`: Возвращается при запуске `Mixed` без `Backend`.

## Типы

### `Backend`

```go
type Backend interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request)
	DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}
```

Обрабатывает декодированные входящие HTTP-запросы и исходящие TCP/UDP-подключения.

### `PeekConn`

```go
type PeekConn struct {
	net.Conn
	// unexported fields
}
```

Оборачивает `net.Conn` в `*bufio.Reader`, позволяя просматривать начальные байты через `Peek` без их потребления.

#### `NewPeekConn`

```go
func NewPeekConn(conn net.Conn) *PeekConn
```

Оборачивает `conn` в `PeekConn` (или возвращает как есть, если это уже `*PeekConn`).

#### `(*PeekConn).Peek`

```go
func (c *PeekConn) Peek(n int) ([]byte, error)
```

Возвращает следующие `n` байт без сдвига позиции чтения.

#### `(*PeekConn).Read`

```go
func (c *PeekConn) Read(p []byte) (int, error)
```

Читает данные из буферизованного ридера, сначала отдавая просмотренные байты.

#### `(*PeekConn).CloseWrite`

```go
func (c *PeekConn) CloseWrite() error
```

Передаёт TCP half-close нижележащему соединению, если оно это поддерживает.

#### `(*PeekConn).DrainBuffered`

```go
func (c *PeekConn) DrainBuffered(dst io.Writer) (int64, error)
```

Записывает уже буферизованные во внутреннем ридере байты в `dst` без дальнейшего чтения из нижележащего соединения.

#### `(*PeekConn).UnwrapTCP`

```go
func (c *PeekConn) UnwrapTCP() (*net.TCPConn, bool)
```

Возвращает нижележащий `*net.TCPConn`, если в буфере ридера `PeekConn` не осталось непрочитанных байт.

### `Mixed`

```go
type Mixed struct {
	Backend              Backend
	H2CHandler           http.Handler
	RequireAuth          bool
	Auth                 *Authenticator
	TrustProxyHdrs       bool
	AllowLegacyProtocols bool
	TLSConfig            *tls.Config
	Tunnels              *TunnelRegistry
	SOCKS5Auth           func(username, password string) bool
	ErrorLog             *log.Logger
	// unexported fields
}
```

Однопортовый мультиплексор протоколов: HTTP/1.x, HTTP CONNECT, незашифрованный HTTP/2 (H2C), SOCKS4/4a и SOCKS5 (TCP CONNECT и UDP ASSOCIATE), с опциональной TLS-терминацией и отслеживанием через `TunnelRegistry`.

#### `NewMixed`

```go
func NewMixed(b Backend) *Mixed
```

Создаёт мультиплексор `Mixed` с бэкендом `b` (`AllowLegacyProtocols: true`, новый `TunnelRegistry`).

#### `NewMixedFromSpec`

```go
func NewMixedFromSpec(spec Spec) (*Mixed, error)
```

Создаёт мультиплексор `Mixed` по конфигурации `spec`. Автоматически отключает `AllowLegacyProtocols`, если включена аутентификация или TLS.

#### `(*Mixed).Serve`

```go
func (m *Mixed) Serve(ln net.Listener) error
```

Принимает входящие соединения на `ln` и передаёт каждое в `ServeConn` до закрытия `ln` или вызова `Shutdown`/`Close`.

#### `(*Mixed).ServeConn`

```go
func (m *Mixed) ServeConn(ctx context.Context, conn net.Conn) error
```

Просматривает начальные байты `conn` и направляет соединение в обработчик SOCKS4, SOCKS5, H2C или HTTP/1.x.

#### `(*Mixed).Shutdown`

```go
func (m *Mixed) Shutdown(ctx context.Context) error
```

Корректно завершает работу слушателей и активных соединений.

#### `(*Mixed).Close`

```go
func (m *Mixed) Close() error
```

Немедленно закрывает все слушатели и активные соединения.

### `ListenerServer` и `Registry`

```go
type ListenerServer interface {
	Serve(ln net.Listener) error
	Shutdown(ctx context.Context) error
}

type Factory func(spec Spec) (ListenerServer, error)
```

- `NewRegistry() *Registry`: Создаёт реестр с предзарегистрированными фабриками `"mixed"`, `"http"`, `"https-proxy"` и `"https"`.
- `(*Registry).Register(typ string, f Factory)`: Регистрирует или заменяет фабрику слушателя (без учёта регистра).
- `(*Registry).Has(typ string) bool`: Проверяет наличие фабрики для `typ`.
- `(*Registry).Build(spec Spec) (ListenerServer, error)`: Создаёт `ListenerServer` для `spec.Type` (по умолчанию `"mixed"`).

### `Spec` и структуры конфигурации

`Spec` передаёт конфигурацию слушателя (`Name`, `Type`, `Listen`, `Backend`, `Auth`, `TLS`, `ACME`, `Reality`, `Fallback`, `Transport`, `Users`, `Method`, `PreSharedKey`, `Password`, `TrustProxyHdrs`, `AllowLegacyProtocols`, `Guard`, `Tunnels`, `Services`, `Egress`, `Options`) во входящую `Factory`.

Вспомогательные структуры: `AuthSpec`, `UserSpec`, `TLSSpec`, `ACMESpec`, `RealitySpec`, `FallbackSpec`, `TransportSpec`, `RateLimitSpec`, `EgressServiceSpec`, `EgressSpec`.

### `Authenticator`

- `NewAuthenticator(auth *AuthSpec, users []UserSpec) (*Authenticator, error)`: Создаёт аутентификатор с поддержкой Basic, Bearer, user/pass и плоских токенов.
- `(*Authenticator).Required() bool`: Возвращает `true`, если аутентификация обязательна.
- `(*Authenticator).AuthenticateHTTP(r *http.Request) (pipeline.Subject, bool, error)`: Аутентифицирует HTTP/CONNECT-запрос.
- `(*Authenticator).AuthenticateSOCKS5(username, password string) (pipeline.Subject, bool)`: Аутентифицирует пару логин/пароль SOCKS5 RFC 1929.

### `HTTPSProxy`

TLS-терминирующий HTTP/1.1 и HTTP/2 forward/`CONNECT` прокси с mTLS (отклоняет внешние расширения AIA/OCSP/CRL), ACME (`http-01` / `tls-alpn-01`) и маскирующим fallback против зондирования.

- `NewHTTPSProxy(cfg HTTPSProxyConfig) (*HTTPSProxy, error)` / `NewHTTPSProxyFromSpec(spec Spec) (*HTTPSProxy, error)`
- `(*HTTPSProxy).TLSConfig() *tls.Config`
- `(*HTTPSProxy).HTTPChallengeHandler(fallback http.Handler) http.Handler`
- `(*HTTPSProxy).Serve(ln net.Listener) error` / `(*HTTPSProxy).Shutdown(ctx context.Context) error`
- `(*HTTPSProxy).ServeHTTP(w http.ResponseWriter, r *http.Request)`

### `TunnelRegistry`

Отслеживает активные долгоживущие прокси-туннели для плавного дренирования при остановке и немедленного отзыва по арендатору/хосту.

- `NewTunnelRegistry() *TunnelRegistry`
- `(*TunnelRegistry).Register(tenantID, host string, closeFn func(reason string)) func()`
- `(*TunnelRegistry).RevokeTenant(tenantID, host string) int`
- `(*TunnelRegistry).Drain(ctx context.Context) error`
- `(*TunnelRegistry).ActiveCount() int`

### `HardeningOptions`

```go
type HardeningOptions struct {
	ControlAPIAddr string
	ProtectedPorts []uint16
	AllowSMTP      bool
}
```

## Функции

- `WithSubject(ctx context.Context, subj pipeline.Subject) context.Context` / `SubjectFromContext(ctx context.Context) (pipeline.Subject, bool)`: Прикрепляет и извлекает аутентифицированный `pipeline.Subject`.
- `SpliceRelayChunked(ctx context.Context, dst io.Writer, src io.Reader, idleTimeout time.Duration, counter *atomic.Int64) (int64, error)`: Копирует данные блоками по 1 МиБ, предварительно дренируя буферизованные байты и разворачивая `*net.TCPConn` на Linux для использования `splice(2)` через `(*net.TCPConn).ReadFrom` (с откатом на пулированный `io.CopyBuffer` для TLS и обёрнутых соединений).
- `IsPublicListenerType(typ string) bool`: Проверяет, является ли `typ` интернет-ориентированным слушателем (`vless-reality`, `reality`, `trojan`, `ss2022`, `https-proxy`, `https`, `2022-blake3-*`).
- `IsPublicListenAddr(listen string) bool`: Проверяет, привязан ли `listen` к wildcard или не-loopback адресу.
- `ControlAPIPortFromAddr(addr string) (uint16, bool)`: Извлекает ненулевой TCP-порт из `addr`.
- `HardenSSRFPolicy(p ssrf.Policy, opts HardeningOptions) ssrf.Policy`: Применяет строгие anti-SSRF настройки (приватные/CGNAT/IMDS CIDR, SMTP/амплификационные/control порты) для публичных серверов.
