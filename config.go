// Package trectacore provides a modular, embeddable Go network proxy and
// egress routing engine supporting in-process integration (http.RoundTripper,
// DialContext) and standalone proxy servers with atomic hot-reload.
package trectacore

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/baibeicha/trectacore/chaos"
)

const (
	ModeRule   = "rule"
	ModeGlobal = "global"
	ModeDirect = "direct"
)

// NormalizeMode validates and normalizes the global routing mode.
func NormalizeMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ModeRule:
		return ModeRule, nil
	case ModeGlobal:
		return ModeGlobal, nil
	case ModeDirect:
		return ModeDirect, nil
	default:
		return "", fmt.Errorf("trectacore: unsupported routing mode %q (expected rule|global|direct)", mode)
	}
}

// Config defines the runtime configuration for a trectacore Engine.
type Config struct {
	Version           int                  `json:"version" yaml:"version"`
	Mode              string               `json:"mode,omitempty" yaml:"mode,omitempty"` // "rule" (default) | "global" | "direct"
	Listeners         []ListenerConfig     `json:"listeners" yaml:"listeners"`
	ControlAPIAddr    string               `json:"control_api_addr,omitempty" yaml:"control_api_addr,omitempty"`
	Egress            *EgressConfig        `json:"egress,omitempty" yaml:"egress,omitempty"`
	DNS               DNSConfig            `json:"dns" yaml:"dns"`
	Geo               GeoConfig            `json:"geo,omitempty" yaml:"geo,omitempty"`
	SSRF              SSRFConfig           `json:"ssrf" yaml:"ssrf"`
	Chaos             chaos.Policy         `json:"chaos" yaml:"chaos"`
	VCR               VCRConfig            `json:"vcr" yaml:"vcr"`
	MITM              MITMConfig           `json:"mitm" yaml:"mitm"`
	TUN               TUNConfig            `json:"tun" yaml:"tun"`
	SysProxy          SysProxyConfig       `json:"sysproxy" yaml:"sysproxy"`
	Subjects          []SubjectConfig      `json:"subjects" yaml:"subjects"`
	Outbounds         []OutboundConfig     `json:"outbounds" yaml:"outbounds"`
	Routes            []RouteConfig        `json:"routes" yaml:"routes"`
	RouteGroups       []RouteGroupConfig   `json:"route_groups,omitempty" yaml:"route_groups,omitempty"`
	RuleProfiles      []RuleProfileConfig  `json:"rule_profiles,omitempty" yaml:"rule_profiles,omitempty"`
	ActiveRuleProfile string               `json:"active_rule_profile,omitempty" yaml:"active_rule_profile,omitempty"`
	DefaultOutbound   string               `json:"default_outbound" yaml:"default_outbound"`
	RingBufferSize    int                  `json:"ring_buffer_size" yaml:"ring_buffer_size"`
	DialTimeout       time.Duration        `json:"dial_timeout" yaml:"dial_timeout"`
	IdleTimeout       time.Duration        `json:"idle_timeout" yaml:"idle_timeout"`
	LatencyTest       LatencyConfig        `json:"latency_test,omitempty" yaml:"latency_test,omitempty"`
	Subscriptions     []SubscriptionConfig `json:"subscriptions,omitempty" yaml:"subscriptions,omitempty"`
}

// GeoConfig configures GeoIP/GeoSite databases and lazy DNS resolution for GeoIP matching.
type GeoConfig struct {
	GeoIPPath              string `json:"geoip_path,omitempty" yaml:"geoip_path,omitempty"`
	GeoSitePath            string `json:"geosite_path,omitempty" yaml:"geosite_path,omitempty"`
	GeoIPURL               string `json:"geoip_url,omitempty" yaml:"geoip_url,omitempty"`
	GeoSiteURL             string `json:"geosite_url,omitempty" yaml:"geosite_url,omitempty"`
	ResolveForGeoIP        *bool  `json:"resolve_for_geoip,omitempty" yaml:"resolve_for_geoip,omitempty"`
	DisableBuiltinFallback bool   `json:"disable_builtin_fallback,omitempty" yaml:"disable_builtin_fallback,omitempty"`
}

// LatencyConfig configures active outbound latency and exit Geo/IP probing.
type LatencyConfig struct {
	URL      string        `json:"url,omitempty" yaml:"url,omitempty"`
	GeoURL   string        `json:"geo_url,omitempty" yaml:"geo_url,omitempty"`
	Interval time.Duration `json:"interval,omitempty" yaml:"interval,omitempty"`
	Timeout  time.Duration `json:"timeout,omitempty" yaml:"timeout,omitempty"`
}

// SubscriptionConfig configures a remote proxy subscription feed.
type SubscriptionConfig struct {
	Name               string        `json:"name" yaml:"name"`
	URL                string        `json:"url" yaml:"url"`
	Enabled            bool          `json:"enabled" yaml:"enabled"`
	UpdateInterval     time.Duration `json:"update_interval,omitempty" yaml:"update_interval,omitempty"`
	TagPrefix          string        `json:"tag_prefix,omitempty" yaml:"tag_prefix,omitempty"`
	InsecureSkipVerify bool          `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
}

// VCRConfig configures HTTP recording and offline replay.
type VCRConfig struct {
	Mode     string `json:"mode" yaml:"mode"` // "off" | "record" | "replay" | "auto"
	DBPath   string `json:"db_path" yaml:"db_path"`
	JSONPath string `json:"json_path" yaml:"json_path"`
}

// MITMConfig configures optional TLS interception and Root CA paths.
type MITMConfig struct {
	Enabled         bool     `json:"enabled" yaml:"enabled"`
	CertPath        string   `json:"cert_path" yaml:"cert_path"`
	KeyPath         string   `json:"key_path" yaml:"key_path"`
	BypassDomains   []string `json:"bypass_domains" yaml:"bypass_domains"`
	BypassSuffixes  []string `json:"bypass_suffixes" yaml:"bypass_suffixes"`
	MaxCaptureBytes int      `json:"max_capture_bytes" yaml:"max_capture_bytes"`
}

// TUNConfig configures the optional Wintun/gVisor TUN interface.
type TUNConfig struct {
	Enabled       bool     `json:"enabled" yaml:"enabled"`
	Name          string   `json:"name" yaml:"name"`
	MTU           int      `json:"mtu" yaml:"mtu"`
	Addr          string   `json:"addr" yaml:"addr"`
	DNS           string   `json:"dns" yaml:"dns"`
	ExcludeCIDRs  []string `json:"exclude_cidrs" yaml:"exclude_cidrs"`
	BypassDomains []string `json:"bypass_domains" yaml:"bypass_domains"`
	FakeIPPrefix  string   `json:"fake_ip_prefix" yaml:"fake_ip_prefix"`
}

// SysProxyConfig configures automatic OS system proxy management.
type SysProxyConfig struct {
	Enabled bool     `json:"enabled" yaml:"enabled"`
	Bypass  []string `json:"bypass" yaml:"bypass"`
}

// DNSConfig configures split-DNS resolution, DoH/DoT upstreams, and TTL caching.
type DNSConfig struct {
	DefaultUpstreams []string        `json:"default_upstreams" yaml:"default_upstreams"`
	Rules            []DNSRuleConfig `json:"rules" yaml:"rules"`
	MinTTL           time.Duration   `json:"min_ttl" yaml:"min_ttl"`
	MaxTTL           time.Duration   `json:"max_ttl" yaml:"max_ttl"`
	QueryTimeout     time.Duration   `json:"query_timeout" yaml:"query_timeout"`
	DoHUseGET        bool            `json:"doh_use_get" yaml:"doh_use_get"`
}

// DNSRuleConfig maps a domain suffix to specific upstream DNS servers.
type DNSRuleConfig struct {
	DomainSuffix string   `json:"domain_suffix" yaml:"domain_suffix"`
	Upstreams    []string `json:"upstreams" yaml:"upstreams"`
}

// ListenerConfig configures an inbound proxy or egress gateway listener.
type ListenerConfig struct {
	Name           string                   `json:"name" yaml:"name"`
	Type           string                   `json:"type" yaml:"type"` // "mixed" | "http" | "https-proxy" | "vless-reality" | "trojan" | "ss2022" | "reverse-egress"
	Listen         string                   `json:"listen" yaml:"listen"`
	Auth           *ListenerAuthConfig      `json:"auth,omitempty" yaml:"auth,omitempty"`
	TLS            *ListenerTLSConfig       `json:"tls,omitempty" yaml:"tls,omitempty"`
	ACME           *ACMEConfig              `json:"acme,omitempty" yaml:"acme,omitempty"`
	Reality        *RealityConfig           `json:"reality,omitempty" yaml:"reality,omitempty"`
	Fallback       *FallbackConfig          `json:"fallback,omitempty" yaml:"fallback,omitempty"`
	Transport      *ListenerTransportConfig `json:"transport,omitempty" yaml:"transport,omitempty"`
	Users          []ListenerUserConfig     `json:"users,omitempty" yaml:"users,omitempty"`
	Method         string                   `json:"method,omitempty" yaml:"method,omitempty"`
	PreSharedKey   string                   `json:"preshared_key,omitempty" yaml:"preshared_key,omitempty"`
	Password       string                   `json:"password,omitempty" yaml:"password,omitempty"`
	TrustProxyHdrs bool                     `json:"trust_proxy_headers,omitempty" yaml:"trust_proxy_headers,omitempty"`
	Services       []EgressServiceConfig    `json:"services,omitempty" yaml:"services,omitempty"`
	Egress         *EgressConfig            `json:"egress,omitempty" yaml:"egress,omitempty"`
	Options        map[string]any           `json:"options,omitempty" yaml:"options,omitempty"`
}

// ListenerAuthConfig configures inbound authentication for proxy and egress listeners.
type ListenerAuthConfig struct {
	Required       bool                 `json:"required,omitempty" yaml:"required,omitempty"`
	Mode           string               `json:"mode,omitempty" yaml:"mode,omitempty"` // "any" | "basic" | "bearer" | "userpass" | "mtls" | "jwt" | "apikey"
	Users          []ListenerUserConfig `json:"users,omitempty" yaml:"users,omitempty"`
	Tokens         []string             `json:"tokens,omitempty" yaml:"tokens,omitempty"`
	AllowAnonymous bool                 `json:"allow_anonymous,omitempty" yaml:"allow_anonymous,omitempty"`
}

// ListenerUserConfig defines one authorized client credential or identity on a listener.
type ListenerUserConfig struct {
	ID       string            `json:"id,omitempty" yaml:"id,omitempty"`
	Username string            `json:"username,omitempty" yaml:"username,omitempty"`
	Password string            `json:"password,omitempty" yaml:"password,omitempty"`
	Token    string            `json:"token,omitempty" yaml:"token,omitempty"`
	UUID     string            `json:"uuid,omitempty" yaml:"uuid,omitempty"`
	Flow     string            `json:"flow,omitempty" yaml:"flow,omitempty"`
	Role     string            `json:"role,omitempty" yaml:"role,omitempty"`
	Tags     map[string]string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// ListenerTLSConfig configures server TLS termination and optional client mTLS verification.
type ListenerTLSConfig struct {
	Enabled           bool        `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	CertPath          string      `json:"cert_path,omitempty" yaml:"cert_path,omitempty"`
	KeyPath           string      `json:"key_path,omitempty" yaml:"key_path,omitempty"`
	CertPEM           string      `json:"cert_pem,omitempty" yaml:"cert_pem,omitempty"`
	KeyPEM            string      `json:"key_pem,omitempty" yaml:"key_pem,omitempty"`
	ClientCA          string      `json:"client_ca,omitempty" yaml:"client_ca,omitempty"`
	ClientCAPEM       string      `json:"client_ca_pem,omitempty" yaml:"client_ca_pem,omitempty"`
	RequireClientCert bool        `json:"require_client_cert,omitempty" yaml:"require_client_cert,omitempty"`
	ServerName        string      `json:"server_name,omitempty" yaml:"server_name,omitempty"`
	ALPN              []string    `json:"alpn,omitempty" yaml:"alpn,omitempty"`
	MinVersion        string      `json:"min_version,omitempty" yaml:"min_version,omitempty"`
	ACME              *ACMEConfig `json:"acme,omitempty" yaml:"acme,omitempty"`
}

// ACMEConfig configures automatic TLS certificate provisioning via ACME / Let's Encrypt.
type ACMEConfig struct {
	Enabled      bool     `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Domains      []string `json:"domains,omitempty" yaml:"domains,omitempty"`
	Email        string   `json:"email,omitempty" yaml:"email,omitempty"`
	CacheDir     string   `json:"cache_dir,omitempty" yaml:"cache_dir,omitempty"`
	DirectoryURL string   `json:"directory_url,omitempty" yaml:"directory_url,omitempty"`
	Challenge    string   `json:"challenge,omitempty" yaml:"challenge,omitempty"` // "http-01" | "tls-alpn-01"
	HTTPAddr     string   `json:"http_addr,omitempty" yaml:"http_addr,omitempty"`
}

// RealityConfig configures a VLESS+REALITY server inbound.
type RealityConfig struct {
	PrivateKey  string        `json:"private_key,omitempty" yaml:"private_key,omitempty"`
	PublicKey   string        `json:"public_key,omitempty" yaml:"public_key,omitempty"`
	ShortIDs    []string      `json:"short_ids,omitempty" yaml:"short_ids,omitempty"`
	Dest        string        `json:"dest,omitempty" yaml:"dest,omitempty"`
	ServerNames []string      `json:"server_names,omitempty" yaml:"server_names,omitempty"`
	MaxTimeDiff time.Duration `json:"max_time_diff,omitempty" yaml:"max_time_diff,omitempty"`
	UUIDs       []string      `json:"uuids,omitempty" yaml:"uuids,omitempty"`
}

// FallbackConfig configures anti-probing masquerade fallback behavior.
type FallbackConfig struct {
	Addr       string `json:"addr,omitempty" yaml:"addr,omitempty"`
	RootDir    string `json:"root_dir,omitempty" yaml:"root_dir,omitempty"`
	StaticHTML string `json:"static_html,omitempty" yaml:"static_html,omitempty"`
	StatusCode int    `json:"status_code,omitempty" yaml:"status_code,omitempty"`
	TLS        bool   `json:"tls,omitempty" yaml:"tls,omitempty"`
	ServerName string `json:"server_name,omitempty" yaml:"server_name,omitempty"`
}

// ListenerTransportConfig configures underlying stream framing for an inbound listener.
type ListenerTransportConfig struct {
	Type       string            `json:"type,omitempty" yaml:"type,omitempty"` // "tcp" | "ws" | "xhttp"
	Path       string            `json:"path,omitempty" yaml:"path,omitempty"`
	HostHeader string            `json:"host_header,omitempty" yaml:"host_header,omitempty"`
	Headers    map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
}

// RateLimitConfig configures rate, concurrency, and bandwidth quotas.
type RateLimitConfig struct {
	RequestsPerSecond float64       `json:"requests_per_second,omitempty" yaml:"requests_per_second,omitempty"`
	Burst             int           `json:"burst,omitempty" yaml:"burst,omitempty"`
	MaxConcurrent     int           `json:"max_concurrent,omitempty" yaml:"max_concurrent,omitempty"`
	BandwidthBytesPS  int64         `json:"bandwidth_bytes_per_sec,omitempty" yaml:"bandwidth_bytes_per_sec,omitempty"`
	MonthlyQuotaBytes int64         `json:"monthly_quota_bytes,omitempty" yaml:"monthly_quota_bytes,omitempty"`
	Window            time.Duration `json:"window,omitempty" yaml:"window,omitempty"`
}

// EgressServiceConfig configures a terminating reverse-egress upstream service with credential injection.
type EgressServiceConfig struct {
	Name               string            `json:"name" yaml:"name"`
	PathPrefix         string            `json:"path_prefix,omitempty" yaml:"path_prefix,omitempty"`
	HostHeader         string            `json:"host_header,omitempty" yaml:"host_header,omitempty"`
	TargetBaseURL      string            `json:"target_base_url" yaml:"target_base_url"`
	InjectHeaders      map[string]string `json:"inject_headers,omitempty" yaml:"inject_headers,omitempty"`
	StripHeaders       []string          `json:"strip_headers,omitempty" yaml:"strip_headers,omitempty"`
	MTLSClientCert     string            `json:"mtls_client_cert,omitempty" yaml:"mtls_client_cert,omitempty"`
	MTLSClientKey      string            `json:"mtls_client_key,omitempty" yaml:"mtls_client_key,omitempty"`
	MTLSCACert         string            `json:"mtls_ca_cert,omitempty" yaml:"mtls_ca_cert,omitempty"`
	InsecureSkipVerify bool              `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
	AllowedSubjects    []string          `json:"allowed_subjects,omitempty" yaml:"allowed_subjects,omitempty"`
	RateLimit          *RateLimitConfig  `json:"rate_limit,omitempty" yaml:"rate_limit,omitempty"`
	CacheTTL           time.Duration     `json:"cache_ttl,omitempty" yaml:"cache_ttl,omitempty"`
}

// EgressConfig configures corporate reverse-egress gateway dependencies and policies.
type EgressConfig struct {
	Services      []EgressServiceConfig `json:"services,omitempty" yaml:"services,omitempty"`
	RedisAddr     string                `json:"redis_addr,omitempty" yaml:"redis_addr,omitempty"`
	RedisPassword string                `json:"redis_password,omitempty" yaml:"redis_password,omitempty"`
	RedisDB       int                   `json:"redis_db,omitempty" yaml:"redis_db,omitempty"`
	VaultAddr     string                `json:"vault_addr,omitempty" yaml:"vault_addr,omitempty"`
	VaultToken    string                `json:"vault_token,omitempty" yaml:"vault_token,omitempty"`
	JWTIssuer     string                `json:"jwt_issuer,omitempty" yaml:"jwt_issuer,omitempty"`
	JWTAudience   string                `json:"jwt_audience,omitempty" yaml:"jwt_audience,omitempty"`
	JWTSecret     string                `json:"jwt_secret,omitempty" yaml:"jwt_secret,omitempty"`
	JWKSURL       string                `json:"jwks_url,omitempty" yaml:"jwks_url,omitempty"`
	APIKeys       map[string]string     `json:"api_keys,omitempty" yaml:"api_keys,omitempty"`
	AuditEnabled  bool                  `json:"audit_enabled,omitempty" yaml:"audit_enabled,omitempty"`
	AuditLogPath  string                `json:"audit_log_path,omitempty" yaml:"audit_log_path,omitempty"`
	OTelEndpoint  string                `json:"otel_endpoint,omitempty" yaml:"otel_endpoint,omitempty"`
	OTelService   string                `json:"otel_service,omitempty" yaml:"otel_service,omitempty"`
}

// SSRFConfig configures post-DNS socket address filtering.
type SSRFConfig struct {
	DenyPrivateNetworks bool     `json:"deny_private_networks" yaml:"deny_private_networks"`
	AllowCIDRs          []string `json:"allow_cidrs" yaml:"allow_cidrs"`
	DenyCIDRs           []string `json:"deny_cidrs" yaml:"deny_cidrs"`
	DenyPorts           []uint16 `json:"deny_ports,omitempty" yaml:"deny_ports,omitempty"`
}

// SubjectConfig defines zero-trust egress policy rules for an authenticated caller.
type SubjectConfig struct {
	ID           string   `json:"id" yaml:"id"`
	AllowDomains []string `json:"allow_domains" yaml:"allow_domains"`
	AllowPorts   []uint16 `json:"allow_ports" yaml:"allow_ports"`
	AllowMethods []string `json:"allow_methods" yaml:"allow_methods"`
}

// OutboundConfig defines an upstream transport, proxy chain, DAG graph, or balanced pool.
type OutboundConfig struct {
	Name               string            `json:"name" yaml:"name"`
	Type               string            `json:"type" yaml:"type"` // "direct" | "pool" | "block" | "http" | "https" | "socks5" | "trojan" | "vless" | "shadowsocks" | "ssh" | "wireguard" | "masque" | "chain" | "graph"
	Addr               string            `json:"addr" yaml:"addr"`
	LocalAddr          string            `json:"local_addr" yaml:"local_addr"`
	Username           string            `json:"username,omitempty" yaml:"username,omitempty"`
	Password           string            `json:"password,omitempty" yaml:"password,omitempty"`
	Bearer             string            `json:"bearer,omitempty" yaml:"bearer,omitempty"`
	TLS                bool              `json:"tls,omitempty" yaml:"tls,omitempty"`
	ServerName         string            `json:"server_name,omitempty" yaml:"server_name,omitempty"`
	InsecureSkipVerify bool              `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
	Transport          string            `json:"transport,omitempty" yaml:"transport,omitempty"`
	Path               string            `json:"path,omitempty" yaml:"path,omitempty"`
	HostHeader         string            `json:"host_header,omitempty" yaml:"host_header,omitempty"`
	Headers            map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	ALPN               []string          `json:"alpn,omitempty" yaml:"alpn,omitempty"`
	Fingerprint        string            `json:"fingerprint,omitempty" yaml:"fingerprint,omitempty"`
	Method             string            `json:"method,omitempty" yaml:"method,omitempty"`
	UUID               string            `json:"uuid,omitempty" yaml:"uuid,omitempty"`
	Flow               string            `json:"flow,omitempty" yaml:"flow,omitempty"`
	PublicKey          string            `json:"public_key,omitempty" yaml:"public_key,omitempty"`
	PrivateKey         string            `json:"private_key,omitempty" yaml:"private_key,omitempty"`
	Passphrase         string            `json:"passphrase,omitempty" yaml:"passphrase,omitempty"`
	PreSharedKey       string            `json:"preshared_key,omitempty" yaml:"preshared_key,omitempty"`
	ShortID            string            `json:"short_id,omitempty" yaml:"short_id,omitempty"`
	KnownHosts         string            `json:"known_hosts,omitempty" yaml:"known_hosts,omitempty"`
	Endpoint           string            `json:"endpoint,omitempty" yaml:"endpoint,omitempty"`
	LocalIPs           []string          `json:"local_ips,omitempty" yaml:"local_ips,omitempty"`
	DNSServers         []string          `json:"dns_servers,omitempty" yaml:"dns_servers,omitempty"`
	MTU                int               `json:"mtu,omitempty" yaml:"mtu,omitempty"`
	KeepAlive          time.Duration     `json:"keep_alive,omitempty" yaml:"keep_alive,omitempty"`
	Options            map[string]any    `json:"options,omitempty" yaml:"options,omitempty"`
	Chain              []string          `json:"chain,omitempty" yaml:"chain,omitempty"`
	Pool               *PoolConfig       `json:"pool,omitempty" yaml:"pool,omitempty"`
	Graph              *GraphConfig      `json:"graph,omitempty" yaml:"graph,omitempty"`
}

// GraphConfig defines a conditional multi-hop proxy routing DAG.
type GraphConfig struct {
	Entry string                     `json:"entry" yaml:"entry"`
	Nodes map[string]GraphNodeConfig `json:"nodes" yaml:"nodes"`
}

// GraphNodeConfig defines one decision node inside a GraphConfig.
type GraphNodeConfig struct {
	Rules   []RouteConfig `json:"rules" yaml:"rules"`
	Default string        `json:"default" yaml:"default"`
	Next    string        `json:"next,omitempty" yaml:"next,omitempty"`
}

// PortRangeConfig represents an inclusive TCP/UDP port range [Min, Max].
type PortRangeConfig struct {
	Min uint16 `json:"min" yaml:"min"`
	Max uint16 `json:"max" yaml:"max"`
}

// GroupFilterConfig dynamically selects matching outbounds into a proxy group/pool.
type GroupFilterConfig struct {
	SubNames     []string `json:"sub_names,omitempty" yaml:"sub_names,omitempty"`
	IncludeRegex string   `json:"include_regex,omitempty" yaml:"include_regex,omitempty"`
	ExcludeRegex string   `json:"exclude_regex,omitempty" yaml:"exclude_regex,omitempty"`
	Types        []string `json:"types,omitempty" yaml:"types,omitempty"`
}

// PoolConfig configures load balancing, smart group selection, active URL-test, and quarantine behavior.
type PoolConfig struct {
	Strategy      string             `json:"strategy" yaml:"strategy"` // "round-robin" | "least-latency" | "consistent-hash" | "sticky-session" | "select" | "url-test" | "fallback"
	Selected      string             `json:"selected,omitempty" yaml:"selected,omitempty"`
	URL           string             `json:"url,omitempty" yaml:"url,omitempty"`
	Interval      time.Duration      `json:"interval,omitempty" yaml:"interval,omitempty"`
	Timeout       time.Duration      `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	Tolerance     int64              `json:"tolerance,omitempty" yaml:"tolerance,omitempty"` // hysteresis in ms for url-test
	HideDead      bool               `json:"hide_dead,omitempty" yaml:"hide_dead,omitempty"`
	StickyTTL     time.Duration      `json:"sticky_ttl" yaml:"sticky_ttl"`
	Cooldown      time.Duration      `json:"cooldown" yaml:"cooldown"`
	FailThreshold int                `json:"fail_threshold" yaml:"fail_threshold"`
	Members       []string           `json:"members" yaml:"members"` // Outbound names referenced as pool members
	Filter        *GroupFilterConfig `json:"filter,omitempty" yaml:"filter,omitempty"`
}

// RouteConfig binds a match rule to a target outbound name and optional next graph node.
type RouteConfig struct {
	Match    MatchRule `json:"match" yaml:"match"`
	Outbound string    `json:"outbound" yaml:"outbound"`
	Next     string    `json:"next,omitempty" yaml:"next,omitempty"`
}

// RouteGroupConfig defines a named, toggleable pack of routing rules sharing a default outbound.
type RouteGroupConfig struct {
	Name        string        `json:"name" yaml:"name"`
	Description string        `json:"description,omitempty" yaml:"description,omitempty"`
	Enabled     bool          `json:"enabled" yaml:"enabled"`
	Outbound    string        `json:"outbound" yaml:"outbound"`
	Locked      bool          `json:"locked,omitempty" yaml:"locked,omitempty"`
	Routes      []RouteConfig `json:"routes" yaml:"routes"`
}

// RuleProfileConfig defines a switchable routing profile preset.
type RuleProfileConfig struct {
	Name            string            `json:"name" yaml:"name"`
	Description     string            `json:"description,omitempty" yaml:"description,omitempty"`
	EnabledGroups   []string          `json:"enabled_groups,omitempty" yaml:"enabled_groups,omitempty"`
	GroupOutbounds  map[string]string `json:"group_outbounds,omitempty" yaml:"group_outbounds,omitempty"`
	DefaultOutbound string            `json:"default_outbound,omitempty" yaml:"default_outbound,omitempty"`
	Mode            string            `json:"mode,omitempty" yaml:"mode,omitempty"`
}

// EffectiveRoutes returns the flattened routing table in evaluation order
// (explicit Routes first with group "", followed by enabled RouteGroups in
// order where empty rule outbounds inherit the group's Outbound), alongside a
// parallel slice of source group names for each rule.
func (c *Config) EffectiveRoutes() ([]RouteConfig, []string) {
	if c == nil {
		return nil, nil
	}
	total := len(c.Routes)
	for _, g := range c.RouteGroups {
		if g.Enabled {
			total += len(g.Routes)
		}
	}
	routes := make([]RouteConfig, 0, total)
	groups := make([]string, 0, total)

	for _, r := range c.Routes {
		routes = append(routes, r)
		groups = append(groups, "")
	}
	for _, g := range c.RouteGroups {
		if !g.Enabled {
			continue
		}
		for _, r := range g.Routes {
			if strings.TrimSpace(r.Outbound) == "" {
				r.Outbound = g.Outbound
			}
			routes = append(routes, r)
			groups = append(groups, g.Name)
		}
	}
	return routes, groups
}

// ApplyRuleProfile applies a named RuleProfileConfig to c, updating Mode,
// DefaultOutbound, RouteGroups enablement and outbounds, and ActiveRuleProfile.
func (c *Config) ApplyRuleProfile(profileName string) error {
	if c == nil {
		return errors.New("trectacore: nil config")
	}
	var found *RuleProfileConfig
	for i := range c.RuleProfiles {
		if c.RuleProfiles[i].Name == profileName {
			found = &c.RuleProfiles[i]
			break
		}
	}
	if found == nil {
		return fmt.Errorf("trectacore: unknown rule profile %q", profileName)
	}
	if found.Mode != "" {
		norm, err := NormalizeMode(found.Mode)
		if err != nil {
			return err
		}
		c.Mode = norm
	}
	if found.DefaultOutbound != "" {
		c.DefaultOutbound = found.DefaultOutbound
	}
	enabledSet := make(map[string]bool, len(found.EnabledGroups))
	for _, gName := range found.EnabledGroups {
		enabledSet[gName] = true
	}
	for i := range c.RouteGroups {
		gName := c.RouteGroups[i].Name
		c.RouteGroups[i].Enabled = enabledSet[gName]
		if ob, ok := found.GroupOutbounds[gName]; ok && ob != "" {
			c.RouteGroups[i].Outbound = ob
		}
	}
	c.ActiveRuleProfile = profileName
	return nil
}

// MatchRule describes matching predicates for routing decisions.
type MatchRule struct {
	MatchAll bool `json:"match_all,omitempty" yaml:"match_all,omitempty"`

	Subjects       []string          `json:"subjects,omitempty" yaml:"subjects,omitempty"`
	SubjectTags    map[string]string `json:"subject_tags,omitempty" yaml:"subject_tags,omitempty"`
	Protocols      []string          `json:"protocols,omitempty" yaml:"protocols,omitempty"`
	Networks       []string          `json:"networks,omitempty" yaml:"networks,omitempty"`
	ExactDomains   []string          `json:"exact_domains,omitempty" yaml:"exact_domains,omitempty"`
	DomainSuffix   []string          `json:"domain_suffix,omitempty" yaml:"domain_suffix,omitempty"`
	DomainKeywords []string          `json:"domain_keywords,omitempty" yaml:"domain_keywords,omitempty"`
	DomainRegex    []string          `json:"domain_regex,omitempty" yaml:"domain_regex,omitempty"`
	GeoIP          []string          `json:"geoip,omitempty" yaml:"geoip,omitempty"`
	GeoSite        []string          `json:"geosite,omitempty" yaml:"geosite,omitempty"`
	DestCIDRs      []string          `json:"dest_cidrs,omitempty" yaml:"dest_cidrs,omitempty"`
	ClientCIDRs    []string          `json:"client_cidrs,omitempty" yaml:"client_cidrs,omitempty"`
	Ports          []uint16          `json:"ports,omitempty" yaml:"ports,omitempty"`
	PortRanges     []PortRangeConfig `json:"port_ranges,omitempty" yaml:"port_ranges,omitempty"`
	Methods        []string          `json:"methods,omitempty" yaml:"methods,omitempty"`
	URLRegex       []string          `json:"url_regex,omitempty" yaml:"url_regex,omitempty"`
	PathPrefixes   []string          `json:"path_prefixes,omitempty" yaml:"path_prefixes,omitempty"`
	Headers        map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	QueryParams    map[string]string `json:"query_params,omitempty" yaml:"query_params,omitempty"`
	ProcessNames   []string          `json:"process_names,omitempty" yaml:"process_names,omitempty"`
	ProcessPaths   []string          `json:"process_paths,omitempty" yaml:"process_paths,omitempty"`
	AllOf          []MatchRule       `json:"all_of,omitempty" yaml:"all_of,omitempty"`
	AnyOf          []MatchRule       `json:"any_of,omitempty" yaml:"any_of,omitempty"`
	Not            *MatchRule        `json:"not,omitempty" yaml:"not,omitempty"`
}

// DefaultConfig returns a production-safe baseline configuration with SSRF
// protection enabled and a direct outbound configured.
func DefaultConfig() *Config {
	return &Config{
		Version: 1,
		SSRF: SSRFConfig{
			DenyPrivateNetworks: true,
		},
		Outbounds: []OutboundConfig{
			{Name: "direct", Type: "direct"},
		},
		DefaultOutbound: "direct",
		RingBufferSize:  1000,
		DialTimeout:     10 * time.Second,
		IdleTimeout:     90 * time.Second,
		LatencyTest: LatencyConfig{
			URL:      "https://www.gstatic.com/generate_204",
			GeoURL:   "http://ip-api.com/json/?fields=status,country,countryCode,query,isp",
			Interval: 30 * time.Second,
			Timeout:  5 * time.Second,
		},
	}
}

var validPoolStrategies = []string{
	"",
	"round-robin",
	"least-latency",
	"consistent-hash",
	"sticky-session",
	"select",
	"url-test",
	"fallback",
}

// Validate checks structural and semantic correctness of the Config before applying it.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("trectacore: nil config")
	}
	if _, err := NormalizeMode(c.Mode); err != nil {
		return err
	}
	if c.RingBufferSize < 0 {
		return fmt.Errorf("trectacore: ring_buffer_size must be >= 0, got %d", c.RingBufferSize)
	}
	if c.LatencyTest.Interval < 0 {
		return fmt.Errorf("trectacore: latency_test.interval must be >= 0, got %s", c.LatencyTest.Interval)
	}
	if c.LatencyTest.Timeout < 0 {
		return fmt.Errorf("trectacore: latency_test.timeout must be >= 0, got %s", c.LatencyTest.Timeout)
	}
	if err := validateCIDRs("ssrf.allow_cidrs", c.SSRF.AllowCIDRs); err != nil {
		return err
	}
	if err := validateCIDRs("ssrf.deny_cidrs", c.SSRF.DenyCIDRs); err != nil {
		return err
	}
	if strings.TrimSpace(c.Geo.GeoIPURL) != "" {
		if err := validateHTTPURL(c.Geo.GeoIPURL); err != nil {
			return fmt.Errorf("trectacore: geo.geoip_url has invalid url %q: %w", c.Geo.GeoIPURL, err)
		}
	}
	if strings.TrimSpace(c.Geo.GeoSiteURL) != "" {
		if err := validateHTTPURL(c.Geo.GeoSiteURL); err != nil {
			return fmt.Errorf("trectacore: geo.geosite_url has invalid url %q: %w", c.Geo.GeoSiteURL, err)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.VCR.Mode)) {
	case "", "off", "record", "replay", "auto":
	default:
		return fmt.Errorf("trectacore: unsupported vcr.mode %q", c.VCR.Mode)
	}

	seenOutbounds := make(map[string]struct{}, len(c.Outbounds))
	outboundNames := map[string]struct{}{
		"block":  {},
		"direct": {},
	}
	for i, ob := range c.Outbounds {
		name := strings.TrimSpace(ob.Name)
		if name == "" {
			return fmt.Errorf("trectacore: outbounds[%d] requires a non-empty name", i)
		}
		if _, exists := seenOutbounds[name]; exists {
			return fmt.Errorf("trectacore: duplicate outbound name %q", name)
		}
		seenOutbounds[name] = struct{}{}
		outboundNames[name] = struct{}{}

		if strings.EqualFold(ob.Type, "pool") {
			if ob.Pool == nil || (len(ob.Pool.Members) == 0 && ob.Pool.Filter == nil) {
				return fmt.Errorf("trectacore: pool outbound %q requires at least one member or filter", name)
			}
			if ob.Pool.Filter != nil {
				if ob.Pool.Filter.IncludeRegex != "" {
					if _, err := regexp.Compile(ob.Pool.Filter.IncludeRegex); err != nil {
						return fmt.Errorf("trectacore: pool %q invalid include_regex: %w", name, err)
					}
				}
				if ob.Pool.Filter.ExcludeRegex != "" {
					if _, err := regexp.Compile(ob.Pool.Filter.ExcludeRegex); err != nil {
						return fmt.Errorf("trectacore: pool %q invalid exclude_regex: %w", name, err)
					}
				}
			}
			if !slices.Contains(validPoolStrategies, strings.ToLower(ob.Pool.Strategy)) {
				return fmt.Errorf("trectacore: pool outbound %q has unknown strategy %q", name, ob.Pool.Strategy)
			}
		}
		if strings.EqualFold(ob.Type, "chain") && len(ob.Chain) == 0 {
			return fmt.Errorf("trectacore: chain outbound %q requires at least one hop", name)
		}
		if strings.EqualFold(ob.Type, "graph") {
			if ob.Graph == nil || strings.TrimSpace(ob.Graph.Entry) == "" || len(ob.Graph.Nodes) == 0 {
				return fmt.Errorf("trectacore: graph outbound %q requires entry and nodes", name)
			}
			if _, ok := ob.Graph.Nodes[ob.Graph.Entry]; !ok {
				return fmt.Errorf("trectacore: graph outbound %q entry node %q does not exist", name, ob.Graph.Entry)
			}
		}
	}

	poolMembers := make(map[string][]string)
	for i, ob := range c.Outbounds {
		if ob.Pool != nil {
			for _, member := range ob.Pool.Members {
				if member == ob.Name {
					return fmt.Errorf("trectacore: pool %q cannot reference itself", ob.Name)
				}
				if _, ok := outboundNames[member]; !ok {
					return fmt.Errorf("trectacore: outbounds[%d] pool %q references unknown member %q", i, ob.Name, member)
				}
			}
			if strings.EqualFold(ob.Type, "pool") {
				poolMembers[ob.Name] = ob.Pool.Members
			}
		}
		for _, hop := range ob.Chain {
			if hop == ob.Name {
				return fmt.Errorf("trectacore: chain %q cannot reference itself", ob.Name)
			}
			if _, ok := outboundNames[hop]; !ok {
				return fmt.Errorf("trectacore: outbounds[%d] chain %q references unknown hop %q", i, ob.Name, hop)
			}
		}
		if ob.Graph != nil {
			for nodeName, node := range ob.Graph.Nodes {
				if node.Default != "" {
					if _, ok := outboundNames[node.Default]; !ok {
						return fmt.Errorf("trectacore: graph %q node %q default %q does not exist", ob.Name, nodeName, node.Default)
					}
				}
				if node.Next != "" {
					if _, ok := ob.Graph.Nodes[node.Next]; !ok {
						return fmt.Errorf("trectacore: graph %q node %q next %q does not exist", ob.Name, nodeName, node.Next)
					}
				}
				for _, r := range node.Rules {
					if err := r.Match.Validate(); err != nil {
						return fmt.Errorf("route %q: %w", r.Outbound, err)
					}
					if r.Outbound != "" {
						if _, ok := outboundNames[r.Outbound]; !ok {
							return fmt.Errorf("trectacore: graph %q node %q references unknown outbound %q", ob.Name, nodeName, r.Outbound)
						}
					}
					if r.Next != "" {
						if _, ok := ob.Graph.Nodes[r.Next]; !ok {
							return fmt.Errorf("trectacore: graph %q node %q rule references unknown next node %q", ob.Name, nodeName, r.Next)
						}
					}
				}
			}
		}
	}

	if err := validatePoolCycles(poolMembers); err != nil {
		return err
	}

	if c.DefaultOutbound != "" {
		if _, ok := outboundNames[c.DefaultOutbound]; !ok {
			return fmt.Errorf("trectacore: default_outbound %q does not exist", c.DefaultOutbound)
		}
	}

	for i, r := range c.Routes {
		if err := r.Match.Validate(); err != nil {
			return fmt.Errorf("route %q: %w", r.Outbound, err)
		}
		if _, ok := outboundNames[r.Outbound]; !ok {
			return fmt.Errorf("trectacore: routes[%d] references unknown outbound %q", i, r.Outbound)
		}
	}

	groupNames := make(map[string]struct{}, len(c.RouteGroups))
	for i, g := range c.RouteGroups {
		name := strings.TrimSpace(g.Name)
		if name == "" {
			return fmt.Errorf("trectacore: route_groups[%d] requires a non-empty name", i)
		}
		if _, exists := groupNames[name]; exists {
			return fmt.Errorf("trectacore: duplicate route_group name %q", name)
		}
		groupNames[name] = struct{}{}

		if g.Outbound != "" {
			if _, ok := outboundNames[g.Outbound]; !ok {
				return fmt.Errorf("trectacore: route_group %q references unknown outbound %q", name, g.Outbound)
			}
		}
		for j, r := range g.Routes {
			if err := r.Match.Validate(); err != nil {
				return fmt.Errorf("route %q: %w", r.Outbound, err)
			}
			out := r.Outbound
			if out == "" {
				out = g.Outbound
			}
			if _, ok := outboundNames[out]; !ok {
				return fmt.Errorf("trectacore: route_group %q routes[%d] resolves to unknown outbound %q", name, j, out)
			}
		}
	}

	profileNames := make(map[string]struct{}, len(c.RuleProfiles))
	for i, p := range c.RuleProfiles {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			return fmt.Errorf("trectacore: rule_profiles[%d] requires a non-empty name", i)
		}
		if _, exists := profileNames[name]; exists {
			return fmt.Errorf("trectacore: duplicate rule_profile name %q", name)
		}
		profileNames[name] = struct{}{}

		if p.Mode != "" {
			if _, err := NormalizeMode(p.Mode); err != nil {
				return fmt.Errorf("trectacore: rule_profile %q: %w", name, err)
			}
		}
		if p.DefaultOutbound != "" {
			if _, ok := outboundNames[p.DefaultOutbound]; !ok {
				return fmt.Errorf("trectacore: rule_profile %q default_outbound %q does not exist", name, p.DefaultOutbound)
			}
		}
		for _, gName := range p.EnabledGroups {
			if _, ok := groupNames[gName]; !ok {
				return fmt.Errorf("trectacore: rule_profile %q references unknown enabled_group %q", name, gName)
			}
		}
		for gName, obName := range p.GroupOutbounds {
			if _, ok := groupNames[gName]; !ok {
				return fmt.Errorf("trectacore: rule_profile %q group_outbounds references unknown group %q", name, gName)
			}
			if _, ok := outboundNames[obName]; !ok {
				return fmt.Errorf("trectacore: rule_profile %q group_outbounds[%q] references unknown outbound %q", name, gName, obName)
			}
		}
	}

	if c.ActiveRuleProfile != "" {
		if _, ok := profileNames[c.ActiveRuleProfile]; !ok {
			return fmt.Errorf("trectacore: active_rule_profile %q does not exist", c.ActiveRuleProfile)
		}
	}

	if addr := strings.TrimSpace(c.ControlAPIAddr); addr != "" {
		if err := validateHostPort(addr); err != nil {
			return fmt.Errorf("trectacore: control_api_addr %q is invalid: %w", c.ControlAPIAddr, err)
		}
	}
	for i, ln := range c.Listeners {
		if strings.TrimSpace(ln.Listen) == "" {
			return fmt.Errorf("trectacore: listeners[%d] requires listen address", i)
		}
		switch strings.ToLower(strings.TrimSpace(ln.Type)) {
		case "", "mixed", "http", "https", "https-proxy", "vless-reality", "reality", "trojan", "ss2022", "reverse-egress", "egress":
		default:
			return fmt.Errorf("trectacore: listeners[%d] has unsupported type %q", i, ln.Type)
		}
		if err := validateListenerConfig(i, ln); err != nil {
			return err
		}
	}
	if c.Egress != nil {
		if err := validateEgressServices("egress.services", c.Egress.Services); err != nil {
			return err
		}
	}

	subNames := make(map[string]struct{}, len(c.Subscriptions))
	for i, sub := range c.Subscriptions {
		name := strings.TrimSpace(sub.Name)
		if name == "" {
			return fmt.Errorf("trectacore: subscriptions[%d] requires a non-empty name", i)
		}
		if _, exists := subNames[name]; exists {
			return fmt.Errorf("trectacore: duplicate subscription name %q", name)
		}
		subNames[name] = struct{}{}

		if sub.UpdateInterval < 0 {
			return fmt.Errorf("trectacore: subscription %q update_interval must be >= 0, got %s", name, sub.UpdateInterval)
		}
		if sub.Enabled {
			if err := validateHTTPURL(sub.URL); err != nil {
				return fmt.Errorf("trectacore: subscription %q has invalid url %q: %w", name, sub.URL, err)
			}
		}
	}

	return nil
}

func validateListenerConfig(idx int, ln ListenerConfig) error {
	if ln.TLS != nil {
		hasCertPath := strings.TrimSpace(ln.TLS.CertPath) != ""
		hasKeyPath := strings.TrimSpace(ln.TLS.KeyPath) != ""
		if hasCertPath != hasKeyPath {
			return fmt.Errorf("trectacore: listeners[%d] tls.cert_path and tls.key_path must both be set", idx)
		}
		hasCertPEM := strings.TrimSpace(ln.TLS.CertPEM) != ""
		hasKeyPEM := strings.TrimSpace(ln.TLS.KeyPEM) != ""
		if hasCertPEM != hasKeyPEM {
			return fmt.Errorf("trectacore: listeners[%d] tls.cert_pem and tls.key_pem must both be set", idx)
		}
	}
	if ln.Reality != nil && ln.Reality.MaxTimeDiff < 0 {
		return fmt.Errorf("trectacore: listeners[%d] reality.max_time_diff must be >= 0, got %s", idx, ln.Reality.MaxTimeDiff)
	}
	if ln.Fallback != nil && ln.Fallback.StatusCode < 0 {
		return fmt.Errorf("trectacore: listeners[%d] fallback.status_code must be >= 0, got %d", idx, ln.Fallback.StatusCode)
	}
	if err := validateEgressServices(fmt.Sprintf("listeners[%d].services", idx), ln.Services); err != nil {
		return err
	}
	if ln.Egress != nil {
		if err := validateEgressServices(fmt.Sprintf("listeners[%d].egress.services", idx), ln.Egress.Services); err != nil {
			return err
		}
	}
	return nil
}

func validateEgressServices(prefix string, services []EgressServiceConfig) error {
	for j, svc := range services {
		if strings.TrimSpace(svc.Name) == "" {
			return fmt.Errorf("trectacore: %s[%d] requires a non-empty name", prefix, j)
		}
		if strings.TrimSpace(svc.TargetBaseURL) == "" {
			return fmt.Errorf("trectacore: %s[%d] (%q) requires target_base_url", prefix, j, svc.Name)
		}
		if err := validateHTTPURL(svc.TargetBaseURL); err != nil {
			return fmt.Errorf("trectacore: %s[%d] (%q) has invalid target_base_url %q: %w", prefix, j, svc.Name, svc.TargetBaseURL, err)
		}
		hasCert := strings.TrimSpace(svc.MTLSClientCert) != ""
		hasKey := strings.TrimSpace(svc.MTLSClientKey) != ""
		if hasCert != hasKey {
			return fmt.Errorf("trectacore: %s[%d] (%q) mtls_client_cert and mtls_client_key must both be set", prefix, j, svc.Name)
		}
	}
	return nil
}

func validateHostPort(addr string) error {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if portStr == "" {
		return errors.New("missing port")
	}
	if _, err := strconv.ParseUint(portStr, 10, 16); err != nil {
		return fmt.Errorf("invalid port %q: %w", portStr, err)
	}
	return nil
}

func validateHTTPURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("url is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return err
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("unsupported scheme %q (want http or https)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return errors.New("missing host")
	}
	return nil
}

func validateCIDRs(field string, raw []string) error {
	for _, s := range raw {
		if _, err := netip.ParsePrefix(strings.TrimSpace(s)); err != nil {
			return fmt.Errorf("trectacore: invalid CIDR %q in %s: %w", s, field, err)
		}
	}
	return nil
}

func validatePoolCycles(poolMembers map[string][]string) error {
	if len(poolMembers) == 0 {
		return nil
	}
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := make(map[string]int, len(poolMembers))
	var visit func(name string) error
	visit = func(name string) error {
		color[name] = visiting
		for _, member := range poolMembers[name] {
			if _, isPool := poolMembers[member]; !isPool {
				continue
			}
			switch color[member] {
			case visiting:
				return fmt.Errorf("trectacore: pool dependency cycle involving %q and %q", name, member)
			case unvisited:
				if err := visit(member); err != nil {
					return err
				}
			}
		}
		color[name] = visited
		return nil
	}
	for name := range poolMembers {
		if color[name] == unvisited {
			if err := visit(name); err != nil {
				return err
			}
		}
	}
	return nil
}

// Validate checks every predicate, including nested and disabled rules.
func (m MatchRule) Validate() error { return toRouterMatchOnly(m).Validate() }
