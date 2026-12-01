//go:build !windows && !linux

package tun

import "errors"

// ErrUnsupportedPlatform is returned when OS TUN route/address configuration is
// invoked on an unsupported operating system.
var ErrUnsupportedPlatform = errors.New("tun: unsupported operating system")

func configureDevice(ifname string, cfg Config) error {
	return ErrUnsupportedPlatform
}

func cleanupDevice(ifname string, cfg Config) {}
