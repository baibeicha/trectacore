// Package presets provides full-featured trectacore registries and engine
// options including DPI-evasion transports and OS process attribution.
package presets

import (
	"net/netip"

	"github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/process"
	"github.com/baibeicha/trectacore/router"
	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/shadowsocks"
	"github.com/baibeicha/trectacore/transport/ssh"
	"github.com/baibeicha/trectacore/transport/trojan"
	"github.com/baibeicha/trectacore/transport/vless"
)

// DefaultRegistry returns a transport.Registry pre-populated with the core
// transports plus built-in "trojan", "vless", "ssh", and "shadowsocks"/"ss".
func DefaultRegistry() *transport.Registry {
	reg := trectacore.CoreRegistry()
	trojan.Register(reg)
	vless.Register(reg)
	ssh.Register(reg)
	shadowsocks.Register(reg)
	return reg
}

// DefaultInboundRegistry returns an inbound.Registry pre-populated with the
// core listeners plus the "trojan" listener factory.
func DefaultInboundRegistry() *inbound.Registry {
	reg := trectacore.CoreInboundRegistry()
	trojan.RegisterInbound(reg)
	return reg
}

// WithProcessAttribution returns a trectacore.Option that enables OS process
// attribution for local connections using process.LookupByConn.
func WithProcessAttribution() trectacore.Option {
	return trectacore.WithProcessLookup(func(remote, local netip.AddrPort, network string) (router.ProcessInfo, bool) {
		info, ok := process.LookupByConn(remote, local, network)
		if !ok {
			return router.ProcessInfo{}, false
		}
		return router.ProcessInfo{
			PID:  info.PID,
			Name: info.Name,
			Path: info.Path,
		}, true
	})
}

// EngineOptions returns the standard trectacore.Option slice for full-featured
// engines with DPI transports, trojan inbound, and OS process attribution.
func EngineOptions() []trectacore.Option {
	return []trectacore.Option{
		trectacore.WithTransportRegistry(DefaultRegistry()),
		trectacore.WithInboundRegistry(DefaultInboundRegistry()),
		WithProcessAttribution(),
	}
}
