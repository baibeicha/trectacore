# Package `mitm`

`import "github.com/baibeicha/trectacore/mitm"`

Package `mitm` implements on-the-fly TLS certificate generation and HTTP/HTTPS `CONNECT` interception with domain bypass and exchange telemetry.

## Types

### `CA`

```go
type CA struct {
	// unexported fields
}
```

Manages a Root Certificate Authority and mints/caches leaf TLS certificates for intercepted hosts.

#### `GenerateCA`

```go
func GenerateCA(commonName string, validFor time.Duration) (*CA, error)
```

Creates a new ECDSA P-256 Root CA certificate and private key. Defaults `commonName` to `"Trecta Root CA"` and `validFor` to 365 days.

#### `LoadCA`

```go
func LoadCA(certPath, keyPath string) (*CA, error)
```

Loads an existing Root CA certificate and private key from PEM files.

#### `(*CA).SaveCA`

```go
func (ca *CA) SaveCA(certPath, keyPath string) error
```

Writes the Root CA certificate and private key to PEM files.

#### `(*CA).CertPEM`

```go
func (ca *CA) CertPEM() []byte
```

Returns a copy of the Root CA certificate in PEM format.

#### `(*CA).CertForHost`

```go
func (ca *CA) CertForHost(host string) (*tls.Certificate, error)
```

Returns a leaf TLS certificate for `host`, using an LRU cache (1024 entries, 12h TTL) and singleflight deduplication.

#### `(*CA).CertForTenantHost`

```go
func (ca *CA) CertForTenantHost(tenantID, host string) (*tls.Certificate, error)
```

Mints or reuses a per-tenant intermediate CA (LRU cache of 256 tenants, 7-day validity) signed by `ca`, and returns a leaf TLS certificate for `host` with the tenant intermediate certificate included in the chain. Falls back to `CertForHost` if `tenantID` is empty.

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

Represents a single decrypted HTTP request/response pair observed by the MITM interceptor.

### `Config`

```go
type Config struct {
	CA               *CA
	BypassDomains    []string
	BypassSuffixes   []string
	MaxCaptureBytes  int
	IdleTimeout      time.Duration
	EnableHTTP2      bool
	OnExchange       func(Exchange)
	WrapRequestBody  func(req *http.Request, body io.ReadCloser) (io.ReadCloser, error)
	WrapResponseBody func(req *http.Request, resp *http.Response, body io.ReadCloser) (io.ReadCloser, error)
}
```

Configures an `Interceptor`. `WrapRequestBody` and `WrapResponseBody` allow streaming inspection or transformation of HTTP bodies without full-body RAM buffering.

### `Interceptor`

```go
type Interceptor struct {
	// unexported fields
}
```

Handles HTTP `CONNECT` tunnels, performing TLS MITM decryption when appropriate and transparent tunneling for bypassed or non-TLS traffic.

#### `NewInterceptor`

```go
func NewInterceptor(cfg Config) *Interceptor
```

Creates an `Interceptor` from `Config`.

#### `(*Interceptor).ShouldBypass`

```go
func (i *Interceptor) ShouldBypass(host string) bool
```

Returns `true` if `host` matches `BypassDomains` or `BypassSuffixes`.

#### `(*Interceptor).ServeConnect`

```go
func (i *Interceptor) ServeConnect(ctx context.Context, clientConn net.Conn, upstreamConn net.Conn, targetHost string, subject string, rt http.RoundTripper) error
```

Handles an established `CONNECT` tunnel, either bypassing transparently or performing TLS interception and forwarding HTTP/1.x or HTTP/2 requests through `rt`.
