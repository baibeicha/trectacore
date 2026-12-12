//go:build !linux

package transport

import (
	"net"
	"syscall"
)

func localBindControl(_ bool, base func(network, address string, c syscall.RawConn) error) func(network, address string, c syscall.RawConn) error {
	return base
}

// ListenConfigWithReusePort returns a default net.ListenConfig on non-Linux platforms.
func ListenConfigWithReusePort() net.ListenConfig {
	return net.ListenConfig{}
}
