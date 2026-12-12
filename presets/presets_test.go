package presets

import (
	"context"
	"strings"
	"testing"

	"github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/transport"
)

func TestDefaultRegistryIncludesCoreAndDPITransports(t *testing.T) {
	reg := DefaultRegistry()
	for _, typ := range []string{"direct", "block", "http", "https", "socks5", "trojan", "vless", "ssh", "shadowsocks", "ss"} {
		_, err := reg.Build(transport.Spec{Type: typ})
		if err != nil && strings.Contains(err.Error(), "unsupported outbound type") {
			t.Fatalf("expected transport %q to be registered, got %v", typ, err)
		}
	}
}

func TestDefaultInboundRegistryIncludesTrojan(t *testing.T) {
	reg := DefaultInboundRegistry()
	for _, typ := range []string{"mixed", "http", "https-proxy", "https", "trojan"} {
		if !reg.Has(typ) {
			t.Fatalf("expected inbound type %q to be registered", typ)
		}
	}
	if _, err := reg.Build(inbound.Spec{Type: "trojan", Listen: "127.0.0.1:0"}); err == nil {
		t.Fatal("expected trojan inbound without password/TLS to fail validation, not unsupported type")
	} else if strings.Contains(err.Error(), "unsupported listener type") {
		t.Fatalf("expected trojan inbound to be registered, got %v", err)
	}
}

func TestEngineOptionsConstructsEngine(t *testing.T) {
	cfg := trectacore.DefaultConfig()
	eng, err := trectacore.New(cfg, EngineOptions()...)
	if err != nil {
		t.Fatalf("New with EngineOptions: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()
}
