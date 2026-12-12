# Package `vcr`

`import "github.com/baibeicha/trectacore/vcr"`

Package `vcr` provides HTTP traffic recording, deterministic offline replay, persistent JSON storage, and cURL / HAR 1.2 export using only the Go stdlib.

## Variables

```go
var ErrNotFound = errors.New("vcr: interaction not found")
```

Returned when no recorded interaction matches a `MatchKey`.

## Types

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

Controls how the VCR `RoundTripper` handles requests.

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

Represents a single recorded HTTP request/response exchange.

### `MatchKey`

```go
type MatchKey struct {
	Method      string `json:"method"`
	URL         string `json:"url"`
	Subject     string `json:"subject,omitempty"`
	ReqBodyHash string `json:"req_body_hash,omitempty"`
}
```

Identifies an HTTP interaction for replay lookup.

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

Persists and queries recorded HTTP interactions.

### `MemoryStore`

```go
type MemoryStore struct {
	// unexported fields
}
```

Thread-safe in-memory `Store` implementation.

- `NewMemoryStore() *MemoryStore`
- `Save`, `Find`, `List`, `Clear`, `Close`

### `JSONFileStore`

```go
type JSONFileStore struct {
	// unexported fields
}
```

Thread-safe persistent `Store` backed by an atomically written JSON file.

- `NewJSONFileStore(path string) (*JSONFileStore, error)`
- `Save`, `Find`, `List`, `Clear`, `Close`

### `RedactingStore`

```go
type RedactingStore struct {
	// unexported fields
}
```

Wraps a `vcr.Store` and redacts sensitive HTTP headers (such as `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, and headers containing `token`/`secret`/`password`/`credential`) as well as registered secret substrings with `"[REDACTED]"` before persisting any `Interaction`.

- `NewRedactingStore(inner Store, extraSecrets ...string) *RedactingStore`: Wraps `inner` and registers optional `extraSecrets`.
- `(*RedactingStore).AddSecrets(secrets ...string)`: Thread-safely registers additional secret substrings to scrub from URLs, headers, and bodies before `Save`.
- `Save`, `Find`, `List`, `Clear`, `Close`

## Functions

### `WithSubject` / `SubjectFromContext`

```go
func WithSubject(ctx context.Context, subject string) context.Context
func SubjectFromContext(ctx context.Context) string
```

Attaches and extracts a caller subject identifier in `context.Context` for VCR matching and recording.

### `ComputeBodyHash`

```go
func ComputeBodyHash(body []byte) string
```

Returns the lowercase hex SHA-256 digest of `body` (or `""` if empty).

### `RoundTripper`

```go
func RoundTripper(mode Mode, store Store, next http.RoundTripper) http.RoundTripper
```

Wraps `next` with VCR recording/replay behavior according to `mode`.

### `ExportCURL`

```go
func ExportCURL(item Interaction) string
```

Formats a recorded `Interaction` as a shell-escaped `curl` command.

### `ExportHAR`

```go
func ExportHAR(items []Interaction) ([]byte, error)
```

Exports a slice of `Interaction`s as a HAR 1.2 JSON document.
