# Пакет `mitm`

`import "github.com/baibeicha/trectacore/mitm"`

Пакет `mitm` реализует динамическую генерацию TLS-сертификатов и перехват HTTP/HTTPS `CONNECT` с обходом доменов (bypass) и телеметрией HTTP-обменов.

## Типы

### `CA`

```go
type CA struct {
	// unexported fields
}
```

Управляет корневым центром сертификации (Root CA), выпускает и кэширует листовые TLS-сертификаты для перехватываемых хостов.

#### `GenerateCA`

```go
func GenerateCA(commonName string, validFor time.Duration) (*CA, error)
```

Создаёт новый корневой сертификат ECDSA P-256 и приватный ключ. По умолчанию `commonName` = `"Trecta Root CA"`, `validFor` = 365 дней.

#### `LoadCA`

```go
func LoadCA(certPath, keyPath string) (*CA, error)
```

Загружает существующий корневой сертификат и приватный ключ из PEM-файлов.

#### `(*CA).SaveCA`

```go
func (ca *CA) SaveCA(certPath, keyPath string) error
```

Сохраняет корневой сертификат и приватный ключ в PEM-файлы.

#### `(*CA).CertPEM`

```go
func (ca *CA) CertPEM() []byte
```

Возвращает копию корневого сертификата в формате PEM.

#### `(*CA).CertForHost`

```go
func (ca *CA) CertForHost(host string) (*tls.Certificate, error)
```

Возвращает листовой TLS-сертификат для `host`, используя LRU-кэш (1024 записи, TTL 12 часов) и singleflight-дедупликацию.

### `Exchange`

```go
type Exchange struct {
	ID          string        `json:"id"`
	Method      string        `json:"method"`
	URL         string        `json:"url"`
	Host        string        `json:"host"`
	ReqHeaders  http.Header   `json:"req_headers,omitempty"`
	ReqBody     []byte        `json:"req_body,omitempty"`
	StatusCode  int           `json:"status_code"`
	RespHeaders http.Header   `json:"resp_headers,omitempty"`
	RespBody    []byte        `json:"resp_body,omitempty"`
	Duration    time.Duration `json:"duration"`
	Subject     string        `json:"subject,omitempty"`
	Timestamp   time.Time     `json:"timestamp"`
}
```

Представляет расшифрованную пару HTTP-запрос/ответ, зафиксированную MITM-перехватчиком.

### `Config`

```go
type Config struct {
	CA              *CA
	BypassDomains   []string
	BypassSuffixes  []string
	MaxCaptureBytes int
	IdleTimeout     time.Duration
	EnableHTTP2     bool
	OnExchange      func(Exchange)
}
```

Конфигурирует `Interceptor`.

### `Interceptor`

```go
type Interceptor struct {
	// unexported fields
}
```

Обрабатывает туннели HTTP `CONNECT`, выполняя TLS MITM-расшифровку или прозрачное туннелирование для исключённых доменов и не-TLS трафика.

#### `NewInterceptor`

```go
func NewInterceptor(cfg Config) *Interceptor
```

Создаёт `Interceptor` из `Config`.

#### `(*Interceptor).ShouldBypass`

```go
func (i *Interceptor) ShouldBypass(host string) bool
```

Возвращает `true`, если `host` совпадает с `BypassDomains` или `BypassSuffixes`.

#### `(*Interceptor).ServeConnect`

```go
func (i *Interceptor) ServeConnect(ctx context.Context, clientConn net.Conn, upstreamConn net.Conn, targetHost string, subject string, rt http.RoundTripper) error
```

Обрабатывает установленный `CONNECT`-туннель: прозрачно пересылает трафик при обходе либо выполняет TLS-перехват и проксирует HTTP/1.x или HTTP/2 запросы через `rt`.
