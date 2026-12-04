# Пакет `pool`

`import "github.com/baibeicha/trectacore/pool"`

Пакет `pool` реализует балансировку нагрузки, sticky-сессии, отслеживание задержки (EWMA) и временный карантин при ошибках для нескольких исходящих `transport.Dialer`.

## Переменные

```go
var (
	ErrNoMembers         = errors.New("pool: no members configured")
	ErrPacketUnsupported = errors.New("pool: no member supports packet dialing")
)
```

- `ErrNoMembers`: Возвращается, если в пуле не настроено ни одного участника.
- `ErrPacketUnsupported`: Возвращается, если ни один участник пула не реализует `transport.PacketDialer`.

## Типы

### `Strategy`

```go
type Strategy string

const (
	StrategyRoundRobin     Strategy = "round-robin"
	StrategyLeastLatency   Strategy = "least-latency"
	StrategyConsistentHash Strategy = "consistent-hash"
	StrategyStickySession  Strategy = "sticky-session"
	StrategySelect         Strategy = "select"
	StrategyURLTest        Strategy = "url-test"
	StrategyFallback       Strategy = "fallback"
)
```

Определяет стратегию выбора исходящего участника пула.

### `MemberSpec`

```go
type MemberSpec struct {
	Name   string
	Dialer transport.Dialer
}
```

Описывает одного участника в `Pool`.

### `Options`

```go
type Options struct {
	Strategy      Strategy
	Selected      string
	Tolerance     time.Duration
	StickyTTL     time.Duration
	Cooldown      time.Duration
	FailThreshold int
}
```

Настраивает балансировку и пороги карантина.

### `MemberHealth`

```go
type MemberHealth struct {
	Name             string    `json:"name"`
	LatencyMS        int64     `json:"latency_ms"`
	Active           bool      `json:"active"`
	Healthy          bool      `json:"healthy"`
	ConsecFailures   int64     `json:"consec_failures"`
	QuarantinedUntil time.Time `json:"quarantined_until,omitempty"`
}
```

Содержит текущее состояние здоровья и задержки одного участника.

### `PoolStatus`

```go
type PoolStatus struct {
	Strategy string         `json:"strategy"`
	Selected string         `json:"selected,omitempty"`
	Leader   string         `json:"leader"`
	Members  []MemberHealth `json:"members"`
}
```

Потокобезопасный снимок состояния `Pool`.

### `Pool`

```go
type Pool struct {
	// unexported fields
}
```

Распределяет подключения между участниками `Dialer` с поддержкой пассивного карантина.

#### `New`

```go
func New(members []MemberSpec, opts Options) (*Pool, error)
```

Создаёт `Pool` из `members` и `opts`. Возвращает `ErrNoMembers`, если `members` пуст.

#### `(*Pool).DialContext`

```go
func (p *Pool) DialContext(ctx context.Context, network, addr string) (net.Conn, error)
```

Устанавливает соединение к `addr` согласно стратегии пула с переключением на здоровых участников при ошибке.

#### `(*Pool).DialWithKey`

```go
func (p *Pool) DialWithKey(ctx context.Context, network, addr, key string) (net.Conn, string, error)
```

Устанавливает соединение с использованием `key` для sticky/consistent-hash и возвращает `(conn, memberName, err)`.

#### `(*Pool).DialPacket`

```go
func (p *Pool) DialPacket(ctx context.Context, addr string) (net.PacketConn, error)
```

Устанавливает пакетное соединение через участника, реализующего `transport.PacketDialer`.

#### `(*Pool).DialPacketWithKey`

```go
func (p *Pool) DialPacketWithKey(ctx context.Context, addr, key string) (net.PacketConn, string, error)
```

Устанавливает пакетное соединение с ключом `key` и возвращает `(packetConn, memberName, err)`.

#### `(*Pool).Close`

```go
func (p *Pool) Close() error
```

Закрывает всех участников пула, реализующих `io.Closer`.

#### `(*Pool).IsHealthy`

```go
func (p *Pool) IsHealthy(name string) bool
```

Возвращает `true`, если указанный участник не находится в карантине.

#### `(*Pool).SetSelected`

```go
func (p *Pool) SetSelected(name string) bool
```

Выбирает активного участника для `StrategySelect`. Возвращает `false`, если `name` не найден.

#### `(*Pool).UpdateLatency`

```go
func (p *Pool) UpdateLatency(name string, rtt time.Duration, ok bool)
```

Фиксирует результат активной проверки для `name`.

#### `(*Pool).UpdateBatch`

```go
func (p *Pool) UpdateBatch(latencies map[string]time.Duration, dead map[string]bool)
```

Пакетно обновляет задержки и флаги недоступности участников.

#### `(*Pool).Leader`

```go
func (p *Pool) Leader() string
```

Возвращает имя текущего предпочтительного участника согласно активной стратегии.

#### `(*Pool).Status`

```go
func (p *Pool) Status() PoolStatus
```

Возвращает снимок `PoolStatus`.
