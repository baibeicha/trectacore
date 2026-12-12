package xtransports

import (
	"testing"

	"github.com/baibeicha/trectacore/presets"
	"github.com/baibeicha/trectacore/transport"
)

func TestRegisterAllProvidesAllPhase2Transports(t *testing.T) {
	reg := presets.DefaultRegistry()
	RegisterAll(reg)

	for _, typ := range []string{"direct", "block", "http", "https", "socks5", "trojan", "vless", "ssh", "shadowsocks", "ss", "ss2022", "wireguard", "wg", "masque", "vless-reality", "reality"} {
		if _, err := reg.Build(transport.Spec{Type: typ}); err != nil && err.Error() == "transport: unsupported outbound type \""+typ+"\"" {
			t.Fatalf("transport type %q was not registered: %v", typ, err)
		}
	}
}
