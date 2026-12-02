//go:build windows

package tun

import (
	"errors"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

var errTUNFDUnsupported = errors.New("tun: TUN file descriptor mode is unsupported on Windows")

func checkTUNFDSupported() error {
	return errTUNFDUnsupported
}

func createTUNFromFD(fd int, mtu int) (wgtun.Device, error) {
	return nil, errTUNFDUnsupported
}
