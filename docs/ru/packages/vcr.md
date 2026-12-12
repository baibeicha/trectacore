# Пакет `vcr`

`import "github.com/baibeicha/trectacore/vcr"`

Пакет `vcr` обеспечивает запись HTTP-трафика, детерминированное офлайн-воспроизведение, постоянное JSON-хранилище и экспорт в cURL / HAR 1.2 на стандартной библиотеке Go.

## Переменные

```go
var ErrNotFound = errors.New("vcr: interaction not found")
```

Возвращается, когда ни одно записанное взаимодействие не совпадает с `MatchKey`.

## Типы

### `Mode`

```go
type Mode string

const (
	ModeOff    Mode = "off"
	ModeRecord Mode = "record"
	ModeReplay Mode = "replay"
	ModeAuto   Mode = "auto"
)
```

Управляет режимом работы VCR `RoundTripper`.

### `Interaction`

```go
type Interaction struct {
	ID          string        `json:"id"`
	Method      string        `json:"method"`
	URL         string        `json:"url"`
	Host        string        `json:"host"`
	Path        string        `json:"path"`
	Subject     string        `json:"subject,omitempty"`
	ReqHeaders  http.Header   `json:"req_headers,omitempty"`
	ReqBody     []byte        `json:"req_body,omitempty"`
	StatusCode  int           `json:"status_code"`
	RespHeaders http.Header   `json:"resp_headers,omitempty"`
	RespBody    []byte        `json:"resp_body,omitempty"`
	Latency     time.Duration `json:"latency"`
	RecordedAt  time.Time     `json:"recorded_at"`
}
```

Представляет одну записанную пару HTTP-запрос/ответ.

### `MatchKey`

```go
type MatchKey struct {
	Method      string `json:"method"`
	URL         string `json:"url"`
	Subject     string `json:"subject,omitempty"`
	ReqBodyHash string `json:"req_body_hash,omitempty"`
}
```

Идентифицирует HTTP-взаимодействие при поиске для воспроизведения.

### `Store`

```go
type Store interface {
	Save(ctx context.Context, item Interaction) error
	Find(ctx context.Context, key MatchKey) (*Interaction, error)
	List(ctx context.Context, limit int) ([]Interaction, error)
	Clear(ctx context.Context) error
	Close() error
}
```

Интерфейс хранения и поиска записанных HTTP-взаимодействий.

### `MemoryStore`

```go
type MemoryStore struct {
	// unexported fields
}
```

Потокобезопасная реализация `Store` в памяти.

- `NewMemoryStore() *MemoryStore`
- `Save`, `Find`, `List`, `Clear`, `Close`

### `JSONFileStore`

```go
type JSONFileStore struct {
	// unexported fields
}
```

Потокобезопасное постоянное хранилище `Store` на основе атомарно записываемого JSON-файла.

- `NewJSONFileStore(path string) (*JSONFileStore, error)`
- `Save`, `Find`, `List`, `Clear`, `Close`

### `RedactingStore`

```go
type RedactingStore struct {
	// unexported fields
}
```

Оборачивает `vcr.Store` и заменяет чувствительные HTTP-заголовки (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key` и заголовки, содержащие `token`/`secret`/`password`/`credential`), а также зарегистрированные секретные подстроки на `"[REDACTED]"` перед сохранением `Interaction`.

- `NewRedactingStore(inner Store, extraSecrets ...string) *RedactingStore`: Оборачивает `inner` и регистрирует опциональные `extraSecrets`.
- `(*RedactingStore).AddSecrets(secrets ...string)`: Потокобезопасно добавляет дополнительные секретные подстроки для очистки URL, заголовков и тел запросов/ответов перед `Save`.
- `Save`, `Find`, `List`, `Clear`, `Close`

## Функции

### `WithSubject` / `SubjectFromContext`

```go
func WithSubject(ctx context.Context, subject string) context.Context
func SubjectFromContext(ctx context.Context) string
```

Прикрепляет и извлекает идентификатор клиента в `context.Context` для сопоставления и записи в VCR.

### `ComputeBodyHash`

```go
func ComputeBodyHash(body []byte) string
```

Возвращает SHA-256 хеш `body` в нижнем регистре hex (или `""`, если тело пустое).

### `RoundTripper`

```go
func RoundTripper(mode Mode, store Store, next http.RoundTripper) http.RoundTripper
```

Оборачивает `next` в VCR-логику записи/воспроизведения согласно `mode`.

### `ExportCURL`

```go
func ExportCURL(item Interaction) string
```

Форматирует записанное `Interaction` в команду `curl`.

### `ExportHAR`

```go
func ExportHAR(items []Interaction) ([]byte, error)
```

Экспортирует срез `Interaction` в JSON-документ формата HAR 1.2.
