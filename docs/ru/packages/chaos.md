# Пакет `chaos`

`import "github.com/baibeicha/trectacore/chaos"`

Пакет `chaos` предоставляет middleware для внедрения сбоев (fault injection) в `http.RoundTripper` и `transport.Dialer`: искусственные задержки, обрыв соединений/запросов, генерацию HTTP-ошибок, ограничение частоты запросов (token bucket) и троттлинг пропускной способности.

## Переменные

```go
var (
	ErrInjectedDrop = errors.New("chaos: dropped by fault injection")
	ErrRateLimited  = errors.New("chaos: rate limit exceeded")
)
```

- `ErrInjectedDrop`: Возвращается, когда правило `chaos` сбрасывает запрос или соединение.
- `ErrRateLimited`: Возвращается обёрнутым `transport.Dialer`, когда превышен лимит token bucket.

## Функции контекста

### `WithSubject` / `SubjectFromContext`

```go
func WithSubject(ctx context.Context, subject string) context.Context
func SubjectFromContext(ctx context.Context) string
```

Прикрепляет и извлекает идентификатор клиента в `context.Context` для сопоставления правил.

### `WithOutbound` / `OutboundFromContext`

```go
func WithOutbound(ctx context.Context, outbound string) context.Context
func OutboundFromContext(ctx context.Context) string
```

Прикрепляет и извлекает имя целевого исходящего подключения в `context.Context`.

## Типы

### `Policy`

```go
type Policy struct {
	Disabled bool   `json:"disabled,omitempty" yaml:"disabled,omitempty"`
	Rules    []Rule `json:"rules,omitempty" yaml:"rules,omitempty"`
}
```

Конфигурация правил внедрения сбоев.

### `Rule`

```go
type Rule struct {
	Name string `json:"name,omitempty" yaml:"name,omitempty"`

	// Предикаты
	Subjects     []string `json:"subjects,omitempty" yaml:"subjects,omitempty"`
	Host         string   `json:"host,omitempty" yaml:"host,omitempty"`
	DomainSuffix []string `json:"domain_suffix,omitempty" yaml:"domain_suffix,omitempty"`
	Ports        []uint16 `json:"ports,omitempty" yaml:"ports,omitempty"`
	Methods      []string `json:"methods,omitempty" yaml:"methods,omitempty"`
	Outbounds    []string `json:"outbounds,omitempty" yaml:"outbounds,omitempty"`

	// Действия
	LatencyMin   time.Duration `json:"latency_min,omitempty" yaml:"latency_min,omitempty"`
	LatencyMax   time.Duration `json:"latency_max,omitempty" yaml:"latency_max,omitempty"`
	DropRate     float64       `json:"drop_rate,omitempty" yaml:"drop_rate,omitempty"`
	ErrorRate    float64       `json:"error_rate,omitempty" yaml:"error_rate,omitempty"`
	StatusCodes  []int         `json:"status_codes,omitempty" yaml:"status_codes,omitempty"`
	RetryAfter   time.Duration `json:"retry_after,omitempty" yaml:"retry_after,omitempty"`
	RateLimitRPS float64       `json:"rate_limit_rps,omitempty" yaml:"rate_limit_rps,omitempty"`
	Burst        int           `json:"burst,omitempty" yaml:"burst,omitempty"`
	BandwidthBps int64         `json:"bandwidth_bps,omitempty" yaml:"bandwidth_bps,omitempty"`
}
```

Определяет предикаты сопоставления и действия. Для срабатывания правила должны совпасть все непустые предикаты.

### `Middleware`

```go
type Middleware struct {
	// unexported fields
}
```

Применяет скомпилированную `Policy` к `http.RoundTripper` и `transport.Dialer`.

#### `NewMiddleware`

```go
func NewMiddleware(policy Policy) *Middleware
```

Компилирует `policy` в потокобезопасный `Middleware`.

#### `(*Middleware).WrapRoundTripper`

```go
func (m *Middleware) WrapRoundTripper(next http.RoundTripper) http.RoundTripper
```

Оборачивает `next` (или `http.DefaultTransport`, если `nil`) в middleware внедрения сбоев.

#### `(*Middleware).WrapDialer`

```go
func (m *Middleware) WrapDialer(next transport.Dialer) transport.Dialer
```

Оборачивает `next` в middleware внедрения сбоев и ограничения скорости.

## Пример использования

```go
mw := chaos.NewMiddleware(chaos.Policy{
	Rules: []chaos.Rule{
		{
			Name:         "slow-api",
			DomainSuffix: []string{"api.example.com"},
			LatencyMin:   100 * time.Millisecond,
			LatencyMax:   300 * time.Millisecond,
			ErrorRate:    0.1,
			StatusCodes:  []int{502, 503},
		},
	},
})

dialer := mw.WrapDialer(baseDialer)
rt := mw.WrapRoundTripper(http.DefaultTransport)
```
