# Пакет `inbound`

`import "github.com/baibeicha/trectacore/inbound"`

Пакет `inbound` реализует однопортовый мультиплексор протоколов (`Mixed`) и обработчики прокси-протоколов (HTTP/1.x, HTTP CONNECT, H2C, SOCKS4/4a, SOCKS5 TCP CONNECT и UDP ASSOCIATE) для `trectacore`.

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

### `Mixed`

```go
type Mixed struct {
	Backend     Backend
	H2CHandler  http.Handler
	RequireAuth bool
	SOCKS5Auth  func(username, password string) bool
	ErrorLog    *log.Logger
	// unexported fields
}
```

Однопортовый мультиплексор протоколов: HTTP/1.x, HTTP CONNECT, незашифрованный HTTP/2 (H2C), SOCKS4/4a и SOCKS5 (TCP CONNECT и UDP ASSOCIATE).

#### `NewMixed`

```go
func NewMixed(b Backend) *Mixed
```

Создаёт мультиплексор `Mixed` с бэкендом `b`.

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
