package trectacore

import (
	"errors"

	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/ssrf"
)

// HasPublicListeners reports whether cfg declares any internet-facing listener type.
func HasPublicListeners(cfg *Config) bool {
	if cfg == nil {
		return false
	}
	for _, ln := range cfg.Listeners {
		if inbound.IsPublicListenerType(ln.Type) {
			return true
		}
	}
	return false
}

// HardenPublicServerConfig enforces public-VPS SSRF and header-trust hardening on cfg.
func HardenPublicServerConfig(cfg *Config) error {
	if cfg == nil {
		return errors.New("trectacore: nil config")
	}

	policy := inbound.HardenSSRFPolicy(fromSSRFConfig(cfg.SSRF), inbound.HardeningOptions{
		ControlAPIAddr: cfg.ControlAPIAddr,
	})
	cfg.SSRF = toSSRFConfig(policy)

	for i := range cfg.Listeners {
		if inbound.IsPublicListenerType(cfg.Listeners[i].Type) {
			cfg.Listeners[i].TrustProxyHdrs = false
		}
	}
	return nil
}

func fromSSRFConfig(c SSRFConfig) ssrf.Policy {
	return ssrf.Policy{
		DenyPrivateNetworks: c.DenyPrivateNetworks,
		AllowCIDRs:          c.AllowCIDRs,
		DenyCIDRs:           c.DenyCIDRs,
		DenyPorts:           c.DenyPorts,
	}
}

func toSSRFConfig(p ssrf.Policy) SSRFConfig {
	return SSRFConfig{
		DenyPrivateNetworks: p.DenyPrivateNetworks,
		AllowCIDRs:          p.AllowCIDRs,
		DenyCIDRs:           p.DenyCIDRs,
		DenyPorts:           p.DenyPorts,
	}
}
