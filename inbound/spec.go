package inbound

import (
	"context"
	"net"
	"time"

	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/ssrf"
)

// ListenerServer is implemented by inbound proxy and egress servers managed by Engine.
type ListenerServer interface {
	Serve(ln net.Listener) error
	Shutdown(ctx context.Context) error
}

// Spec carries listener configuration and runtime dependencies into an inbound Factory.
type Spec struct {
	Name           string
	Type           string
	Listen         string
	Backend        Backend
	Auth           *AuthSpec
	TLS            *TLSSpec
	ACME           *ACMESpec
	Reality        *RealitySpec
	Fallback       *FallbackSpec
	Transport      *TransportSpec
	Users          []UserSpec
	Method         string
	PreSharedKey   string
	Password       string
	TrustProxyHdrs       bool
	AllowLegacyProtocols bool
	Guard                *ssrf.Guard
	Tunnels              *TunnelRegistry
	Services             []EgressServiceSpec
	Egress         *EgressSpec
	Options        map[string]any
}

// RateLimitSpec configures rate, concurrency, and bandwidth quotas for an egress service.
type RateLimitSpec struct {
	RequestsPerSecond float64
	Burst             int
	MaxConcurrent     int
	BandwidthBytesPS  int64
	MonthlyQuotaBytes int64
	Window            time.Duration
}

// EgressServiceSpec configures a terminating reverse-egress upstream service.
type EgressServiceSpec struct {
	Name               string
	PathPrefix         string
	HostHeader         string
	TargetBaseURL      string
	InjectHeaders      map[string]string
	StripHeaders       []string
	MTLSClientCert     string
	MTLSClientKey      string
	MTLSCACert         string
	InsecureSkipVerify bool
	AllowedSubjects    []string
	RateLimit          *RateLimitSpec
	CacheTTL           time.Duration
}

// EgressSpec configures corporate reverse-egress gateway dependencies and policies.
type EgressSpec struct {
	Services      []EgressServiceSpec
	RedisAddr     string
	RedisPassword string
	RedisDB       int
	VaultAddr     string
	VaultToken    string
	JWTIssuer     string
	JWTAudience   string
	JWTSecret     string
	JWKSURL       string
	APIKeys       map[string]string
	AuditEnabled  bool
	AuditLogPath  string
	OTelEndpoint  string
	OTelService   string
}

// AuthSpec configures inbound client authentication.
type AuthSpec struct {
	Required       bool
	Mode           string
	Users          []UserSpec
	Tokens         []string
	AllowAnonymous bool
}

// UserSpec defines a single authorized user/client credential on an inbound listener.
type UserSpec struct {
	ID       string
	Username string
	Password string
	Token    string
	UUID     string
	Flow     string
	Role     string
	Tags     map[string]string
}

// TLSSpec configures server TLS termination and optional client mTLS verification.
type TLSSpec struct {
	Enabled           bool
	CertPath          string
	KeyPath           string
	CertPEM           string
	KeyPEM            string
	ClientCA          string
	ClientCAPEM       string
	RequireClientCert bool
	ServerName        string
	ALPN              []string
	MinVersion        string
	ACME              *ACMESpec
}

// ACMESpec configures ACME automatic certificate provisioning.
type ACMESpec struct {
	Enabled      bool
	Domains      []string
	Email        string
	CacheDir     string
	DirectoryURL string
	Challenge    string
	HTTPAddr     string
}

// RealitySpec configures VLESS+REALITY server handshake parameters.
type RealitySpec struct {
	PrivateKey  string
	PublicKey   string
	ShortIDs    []string
	Dest        string
	ServerNames []string
	MaxTimeDiff time.Duration
	UUIDs       []string
}

// FallbackSpec configures anti-probing masquerade fallback behavior.
type FallbackSpec struct {
	Addr       string
	RootDir    string
	StaticHTML string
	StatusCode int
	TLS        bool
	ServerName string
}

// TransportSpec configures underlying stream framing for an inbound listener.
type TransportSpec struct {
	Type       string
	Path       string
	HostHeader string
	Headers    map[string]string
}

type ctxKeySubject struct{}

// WithSubject attaches an authenticated pipeline.Subject to ctx.
func WithSubject(ctx context.Context, subj pipeline.Subject) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ctxKeySubject{}, subj)
}

// SubjectFromContext extracts an authenticated pipeline.Subject attached by an inbound listener.
func SubjectFromContext(ctx context.Context) (pipeline.Subject, bool) {
	if ctx == nil {
		return pipeline.Subject{}, false
	}
	subj, ok := ctx.Value(ctxKeySubject{}).(pipeline.Subject)
	return subj, ok
}
