# Пакет `router`

`import "github.com/baibeicha/trectacore/router"`

Пакет `router` оценивает политики исходящего доступа (zero-trust egress policies) для субъектов и маршрутизирует исходящие запросы к именованным транспортам, пулам прокси или многошаговым DAG-графам.

## Переменные

```go
var ErrPolicyDenied = errors.New("router: access denied by egress policy")
```

Возвращается, когда запрос нарушает политику доступа `Subject`.

## Типы

### `PortRange`

```go
type PortRange struct {
	Min uint16
	Max uint16
}
```

Включённый диапазон портов TCP/UDP `[Min, Max]`.

### `SubjectPolicy`

```go
type SubjectPolicy struct {
	ID           string
	AllowDomains []string
	AllowPorts   []uint16
	AllowMethods []string
}
```

Определяет ограничения zero-trust для конкретного `Subject.ID`.

### `RuleSpec`

```go
type RuleSpec struct {
	Subjects       []string
	SubjectTags    map[string]string
	Protocols      []string
	Networks       []string
	ExactDomains   []string
	DomainSuffix   []string
	DomainKeywords []string
	DomainRegex    []string
	GeoIP          []string
	GeoSite        []string
	DestCIDRs      []string
	ClientCIDRs    []string
	Ports          []uint16
	PortRanges     []PortRange
	Methods        []string
	URLRegex       []string
	PathPrefixes   []string
	Headers        map[string]string
	QueryParams    map[string]string
	ProcessNames   []string
	ProcessPaths   []string
	AllOf          []RuleSpec
	AnyOf          []RuleSpec
	Not            *RuleSpec
	Outbound       string
	Next           string
	// unexported fields
}
```

Связывает предикаты сопоставления (включая логические комбинаторы `AllOf`, `AnyOf`, `Not`) с целевым `Outbound` и опциональным переходом к узлу DAG `Next`.

### `ProcessInfo`

```go
type ProcessInfo struct {
	PID  uint32
	Name string
	Path string
}
```

Описывает процесс ОС, владеющий сетевым сокетом.

### `Input`

```go
type Input struct {
	Subject       pipeline.Subject
	Host          string
	Port          uint16
	Method        string
	Protocol      string
	Network       string
	DestIP        netip.Addr
	ResolveDestIP func() netip.Addr `json:"-" yaml:"-"`
	URL           string
	Path          string
	Headers       http.Header
	ClientIP      netip.Addr
	Process       ProcessInfo
}
```

Содержит нормализованные атрибуты запроса для авторизации и маршрутизации.

### `GraphNode`

```go
type GraphNode struct {
	Name    string
	Rules   []RuleSpec
	Default string
	Next    string
}
```

Представляет один узел принятия решений в DAG-графе маршрутизации.

### `Graph`

```go
type Graph struct {
	Entry       string
	Nodes       map[string]GraphNode
	Geo         geo.Matcher
	// unexported fields
}
```

Вычисляет направленный ациклический граф `GraphNode` для получения упорядоченного списка исходящих хопов.

#### `(*Graph).SetGeoMatcher`

```go
func (g *Graph) SetGeoMatcher(m geo.Matcher)
```

Устанавливает или заменяет `geo.Matcher` для предикатов GeoIP и GeoSite.

#### `(*Graph).NeedsDestIP`

```go
func (g *Graph) NeedsDestIP() bool
```

Возвращает `true`, если хотя бы одно правило в графе требует разрешения целевого IP (например, `GeoIP` или `DestCIDRs`).

#### `(*Graph).Compile`

```go
func (g *Graph) Compile()
```

Предварительно компилирует все правила графа.

#### `(*Graph).Resolve`

```go
func (g *Graph) Resolve(in Input, validOutbounds map[string]struct{}) ([]string, error)
```

Обходит DAG начиная с `Entry` (глубина до 64) и возвращает упорядоченный список исходящих хопов.

### `Router`

```go
type Router struct {
	// unexported fields
}
```

Выполняет проверку `SubjectPolicy` и маршрутизацию по `RuleSpec`.

#### `New`

```go
func New(subjects []SubjectPolicy, rules []RuleSpec, defaultOutbound string) *Router
```

Создаёт `Router` без `geo.Matcher`.

#### `NewWithGeo`

```go
func NewWithGeo(subjects []SubjectPolicy, rules []RuleSpec, defaultOutbound string, geoMatcher geo.Matcher) *Router
```

Создаёт `Router` с `geo.Matcher`.

#### `(*Router).SetGeoMatcher`

```go
func (r *Router) SetGeoMatcher(m geo.Matcher)
```

Устанавливает или заменяет `geo.Matcher` в `r`.

#### `(*Router).NeedsDestIP`

```go
func (r *Router) NeedsDestIP() bool
```

Возвращает `true`, если хотя бы одно правило в `r` требует разрешения целевого IP.

#### `(*Router).Authorize`

```go
func (r *Router) Authorize(in Input) error
```

Проверяет `in` по подходящей `SubjectPolicy`, возвращая `ErrPolicyDenied` при нарушении.

#### `(*Router).Compile`

```go
func (r *Router) Compile()
```

Предварительно компилирует все правила в `r`.

#### `(*Router).Match`

```go
func (r *Router) Match(in Input, validOutbounds map[string]struct{}) string
```

Возвращает имя выбранного исходящего подключения для `in` или `defaultOutbound`.

#### `(*Router).MatchWithDetail`

```go
func (r *Router) MatchWithDetail(in Input, validOutbounds map[string]struct{}) (outbound string, ruleIdx int, source string)
```

Возвращает имя выбранного исходящего подключения, индекс сработавшего правила (`-1`, если правило не совпало) и источник решения (`"rule"`, `"subject_pool"` или `"default"`).
