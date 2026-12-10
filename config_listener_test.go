package trectacore_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/baibeicha/trectacore"
)

func TestConfigUnmarshalExtendedListenersAndControlAPI(t *testing.T) {
	raw := `{
		"version": 1,
		"mode": "rule",
		"control_api_addr": "127.0.0.1:9091",
		"ssrf": {
			"deny_private_networks": true,
			"deny_ports": [9091, 22, 6379]
		},
		"egress": {
			"redis_addr": "127.0.0.1:6379",
			"redis_db": 2,
			"vault_addr": "https://vault.internal:8200",
			"jwt_issuer": "https://auth.example.com/",
			"jwt_audience": "trecta-egress",
			"audit_enabled": true,
			"audit_log_path": "/var/log/trecta/audit.jsonl",
			"otel_endpoint": "otel.internal:4317",
			"otel_service": "trecta-gateway",
			"api_keys": {"key-1": "svc-billing"},
			"services": [
				{
					"name": "openai",
					"path_prefix": "/v1/openai",
					"host_header": "api.openai.com",
					"target_base_url": "https://api.openai.com",
					"inject_headers": {"Authorization": "Bearer sk-test"},
					"strip_headers": ["X-Internal-Secret"],
					"allowed_subjects": ["agent-a", "svc-billing"],
					"cache_ttl": 30000000000,
					"rate_limit": {
						"requests_per_second": 25.5,
						"burst": 50,
						"max_concurrent": 10,
						"bandwidth_bytes_per_sec": 1048576,
						"monthly_quota_bytes": 10737418240,
						"window": 60000000000
					}
				}
			]
		},
		"listeners": [
			{
				"name": "public-https-proxy",
				"type": "https-proxy",
				"listen": "0.0.0.0:443",
				"trust_proxy_headers": true,
				"auth": {
					"required": true,
					"mode": "any",
					"tokens": ["tok-global"],
					"users": [
						{
							"id": "alice",
							"username": "alice",
							"password": "secret",
							"token": "tok-alice",
							"role": "admin",
							"tags": {"team": "platform"}
						}
					]
				},
				"tls": {
					"enabled": true,
					"cert_path": "/etc/trecta/cert.pem",
					"key_path": "/etc/trecta/key.pem",
					"client_ca": "/etc/trecta/ca.pem",
					"require_client_cert": true,
					"server_name": "proxy.example.com",
					"alpn": ["h2", "http/1.1"],
					"min_version": "1.3"
				},
				"acme": {
					"enabled": true,
					"domains": ["proxy.example.com"],
					"email": "ops@example.com",
					"cache_dir": "/var/lib/trecta/acme",
					"directory_url": "https://acme-v02.api.letsencrypt.org/directory",
					"challenge": "tls-alpn-01",
					"http_addr": ":80"
				},
				"fallback": {
					"addr": "127.0.0.1:8080",
					"static_html": "<h1>Welcome</h1>",
					"status_code": 200,
					"tls": true,
					"server_name": "www.example.com"
				},
				"transport": {
					"type": "ws",
					"path": "/ws",
					"host_header": "cdn.example.com",
					"headers": {"X-Edge": "1"}
				},
				"options": {
					"idle_timeout_sec": 60
				}
			},
			{
				"name": "public-reality",
				"type": "vless-reality",
				"listen": "0.0.0.0:8443",
				"reality": {
					"private_key": "priv-key",
					"public_key": "pub-key",
					"short_ids": ["0123456789abcdef"],
					"dest": "www.microsoft.com:443",
					"server_names": ["www.microsoft.com"],
					"max_time_diff": 60000000000,
					"uuids": ["11111111-1111-1111-1111-111111111111"]
				},
				"users": [
					{
						"id": "bob",
						"uuid": "11111111-1111-1111-1111-111111111111",
						"flow": "xtls-rprx-vision"
					}
				]
			},
			{
				"name": "public-ss2022",
				"type": "ss2022",
				"listen": "0.0.0.0:9443",
				"method": "2022-blake3-aes-128-gcm",
				"preshared_key": "base64-psk",
				"password": "user-key"
			},
			{
				"name": "egress-gw",
				"type": "reverse-egress",
				"listen": "127.0.0.1:8088",
				"services": [
					{
						"name": "stripe",
						"path_prefix": "/stripe",
						"target_base_url": "https://api.stripe.com",
						"insecure_skip_verify": false
					}
				]
			}
		],
		"outbounds": [{"name": "direct", "type": "direct"}],
		"default_outbound": "direct"
	}`

	var cfg trectacore.Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("json.Unmarshal Config: %v", err)
	}

	if cfg.ControlAPIAddr != "127.0.0.1:9091" {
		t.Fatalf("ControlAPIAddr = %q, want %q", cfg.ControlAPIAddr, "127.0.0.1:9091")
	}
	if len(cfg.SSRF.DenyPorts) != 3 || cfg.SSRF.DenyPorts[0] != 9091 {
		t.Fatalf("SSRF.DenyPorts = %v, want [9091 22 6379]", cfg.SSRF.DenyPorts)
	}
	if cfg.Egress == nil {
		t.Fatal("expected non-nil Config.Egress")
	}
	if cfg.Egress.RedisAddr != "127.0.0.1:6379" || cfg.Egress.RedisDB != 2 || !cfg.Egress.AuditEnabled {
		t.Fatalf("unexpected Config.Egress: %+v", cfg.Egress)
	}
	if len(cfg.Egress.Services) != 1 {
		t.Fatalf("expected 1 global egress service, got %d", len(cfg.Egress.Services))
	}
	svc := cfg.Egress.Services[0]
	if svc.Name != "openai" || svc.PathPrefix != "/v1/openai" || svc.TargetBaseURL != "https://api.openai.com" {
		t.Fatalf("unexpected EgressServiceConfig: %+v", svc)
	}
	if svc.CacheTTL != 30*time.Second {
		t.Fatalf("svc.CacheTTL = %v, want 30s", svc.CacheTTL)
	}
	if svc.RateLimit == nil || svc.RateLimit.Burst != 50 || svc.RateLimit.Window != time.Minute {
		t.Fatalf("unexpected RateLimit: %+v", svc.RateLimit)
	}

	if len(cfg.Listeners) != 4 {
		t.Fatalf("expected 4 listeners, got %d", len(cfg.Listeners))
	}

	ln0 := cfg.Listeners[0]
	if ln0.Type != "https-proxy" || !ln0.TrustProxyHdrs {
		t.Fatalf("unexpected listener[0]: %+v", ln0)
	}
	if ln0.Auth == nil || !ln0.Auth.Required || ln0.Auth.Mode != "any" || len(ln0.Auth.Users) != 1 || ln0.Auth.Users[0].ID != "alice" {
		t.Fatalf("unexpected listener[0].Auth: %+v", ln0.Auth)
	}
	if ln0.TLS == nil || !ln0.TLS.Enabled || !ln0.TLS.RequireClientCert || ln0.TLS.MinVersion != "1.3" {
		t.Fatalf("unexpected listener[0].TLS: %+v", ln0.TLS)
	}
	if ln0.ACME == nil || !ln0.ACME.Enabled || ln0.ACME.Challenge != "tls-alpn-01" {
		t.Fatalf("unexpected listener[0].ACME: %+v", ln0.ACME)
	}
	if ln0.Fallback == nil || ln0.Fallback.StatusCode != 200 || !ln0.Fallback.TLS {
		t.Fatalf("unexpected listener[0].Fallback: %+v", ln0.Fallback)
	}
	if ln0.Transport == nil || ln0.Transport.Type != "ws" || ln0.Transport.Path != "/ws" {
		t.Fatalf("unexpected listener[0].Transport: %+v", ln0.Transport)
	}
	if ln0.Options["idle_timeout_sec"] != float64(60) {
		t.Fatalf("unexpected listener[0].Options: %+v", ln0.Options)
	}

	ln1 := cfg.Listeners[1]
	if ln1.Reality == nil || ln1.Reality.Dest != "www.microsoft.com:443" || ln1.Reality.MaxTimeDiff != time.Minute {
		t.Fatalf("unexpected listener[1].Reality: %+v", ln1.Reality)
	}
	if len(ln1.Users) != 1 || ln1.Users[0].Flow != "xtls-rprx-vision" {
		t.Fatalf("unexpected listener[1].Users: %+v", ln1.Users)
	}

	ln2 := cfg.Listeners[2]
	if ln2.Method != "2022-blake3-aes-128-gcm" || ln2.PreSharedKey != "base64-psk" || ln2.Password != "user-key" {
		t.Fatalf("unexpected listener[2]: %+v", ln2)
	}

	ln3 := cfg.Listeners[3]
	if len(ln3.Services) != 1 || ln3.Services[0].Name != "stripe" {
		t.Fatalf("unexpected listener[3].Services: %+v", ln3.Services)
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("unmarshaled config failed Validate(): %v", err)
	}
}

func TestConfigYAMLAndJSONTagsConsistent(t *testing.T) {
	typesToCheck := []reflect.Type{
		reflect.TypeOf(trectacore.Config{}),
		reflect.TypeOf(trectacore.ListenerConfig{}),
		reflect.TypeOf(trectacore.ListenerAuthConfig{}),
		reflect.TypeOf(trectacore.ListenerUserConfig{}),
		reflect.TypeOf(trectacore.ListenerTLSConfig{}),
		reflect.TypeOf(trectacore.ACMEConfig{}),
		reflect.TypeOf(trectacore.RealityConfig{}),
		reflect.TypeOf(trectacore.FallbackConfig{}),
		reflect.TypeOf(trectacore.ListenerTransportConfig{}),
		reflect.TypeOf(trectacore.EgressConfig{}),
		reflect.TypeOf(trectacore.EgressServiceConfig{}),
		reflect.TypeOf(trectacore.RateLimitConfig{}),
		reflect.TypeOf(trectacore.SSRFConfig{}),
	}

	for _, typ := range typesToCheck {
		for i := range typ.NumField() {
			f := typ.Field(i)
			if !f.IsExported() {
				continue
			}
			jTag := strings.Split(f.Tag.Get("json"), ",")[0]
			yTag := strings.Split(f.Tag.Get("yaml"), ",")[0]
			if jTag == "" || yTag == "" {
				t.Errorf("%s.%s missing json or yaml tag (json=%q yaml=%q)", typ.Name(), f.Name, f.Tag.Get("json"), f.Tag.Get("yaml"))
				continue
			}
			if jTag != yTag {
				t.Errorf("%s.%s mismatched tags json=%q yaml=%q", typ.Name(), f.Name, jTag, yTag)
			}
		}
	}
}

func TestConfigValidateListenerTypes(t *testing.T) {
	validTypes := []string{
		"",
		"mixed",
		"http",
		"https",
		"https-proxy",
		"vless-reality",
		"reality",
		"trojan",
		"ss2022",
		"reverse-egress",
		"egress",
		"MIXED",
		"VLESS-REALITY",
	}

	for _, typ := range validTypes {
		cfg := trectacore.DefaultConfig()
		cfg.Listeners = []trectacore.ListenerConfig{
			{
				Name:   "ln-" + typ,
				Type:   typ,
				Listen: "127.0.0.1:1080",
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("Config.Validate() rejected valid listener type %q: %v", typ, err)
		}
	}

	invalidTypes := []string{
		"socks99",
		"unknown",
		"wireguard-inbound",
	}
	for _, typ := range invalidTypes {
		cfg := trectacore.DefaultConfig()
		cfg.Listeners = []trectacore.ListenerConfig{
			{
				Name:   "bad",
				Type:   typ,
				Listen: "127.0.0.1:1080",
			},
		}
		if err := cfg.Validate(); err == nil {
			t.Errorf("Config.Validate() accepted invalid listener type %q", typ)
		}
	}

	t.Run("MissingListenAddr", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		cfg.Listeners = []trectacore.ListenerConfig{
			{Name: "no-addr", Type: "mixed", Listen: "   "},
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("expected error for empty listener listen address")
		}
	})

	t.Run("LegacyMixedAndHTTPBackwardsCompatible", func(t *testing.T) {
		cfg := trectacore.DefaultConfig()
		cfg.Listeners = []trectacore.ListenerConfig{
			{Name: "legacy-default", Listen: "127.0.0.1:1080"},
			{Name: "legacy-mixed", Type: "mixed", Listen: "127.0.0.1:1081"},
			{Name: "legacy-http", Type: "http", Listen: "127.0.0.1:8080"},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("legacy mixed/http config failed validation: %v", err)
		}
	})
}
