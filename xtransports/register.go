// Package xtransports registers Phase 2 extended proxy transports
// (wireguard, masque, vless-reality, ss2022, and smart vless/shadowsocks dispatch)
// into a trectacore transport.Registry.
package xtransports

import (
	"strings"

	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/shadowsocks"
	"github.com/baibeicha/trectacore/transport/vless"
	"github.com/baibeicha/trectacore/xtransports/masque"
	"github.com/baibeicha/trectacore/xtransports/reality"
	"github.com/baibeicha/trectacore/xtransports/ss2022"
	"github.com/baibeicha/trectacore/xtransports/wireguard"
)

// RegisterAll registers wireguard, masque, vless-reality, ss2022, and smart
// vless/shadowsocks factories into reg.
func RegisterAll(reg *transport.Registry) {
	if reg == nil {
		return
	}
	wireguard.Register(reg)
	masque.Register(reg)
	reality.Register(reg)
	ss2022.Register(reg)

	// Smart "shadowsocks" / "ss" dispatch: route 2022-blake3-* methods to ss2022,
	// and SIP002 AEAD methods to transport/shadowsocks.
	ssFactory := func(spec transport.Spec) (transport.Dialer, error) {
		if ss2022.IsMethod2022(spec.Method) {
			return ss2022.NewFromSpec(spec)
		}
		return shadowsocks.NewFromSpec(spec)
	}
	reg.Register("shadowsocks", ssFactory)
	reg.Register("ss", ssFactory)

	// Smart "vless" dispatch: when PublicKey or Fingerprint is set, use REALITY/uTLS;
	// otherwise use pure-stdlib VLESS (TCP/TLS/WS/SplitHTTP).
	reg.Register("vless", func(spec transport.Spec) (transport.Dialer, error) {
		if strings.TrimSpace(spec.PublicKey) != "" || strings.TrimSpace(spec.Fingerprint) != "" {
			return reality.New(spec)
		}
		return vless.NewFromSpec(spec)
	})
}

// RegisterInboundAll registers Phase 3 extended inbound proxy servers
// ("vless-reality"/"reality" and "ss2022"/"2022-blake3-*") into reg.
func RegisterInboundAll(reg *inbound.Registry) {
	if reg == nil {
		return
	}
	reality.RegisterInbound(reg)
	ss2022.RegisterInbound(reg)
}
