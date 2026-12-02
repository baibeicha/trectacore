//go:build !windows

package tun

import (
	"fmt"
	"os"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

func checkTUNFDSupported() error {
	return nil
}

func createTUNFromFD(fd int, mtu int) (wgtun.Device, error) {
	file := os.NewFile(uintptr(fd), "tun")
	if file == nil {
		return nil, fmt.Errorf("tun: invalid file descriptor %d", fd)
	}
	dev, err := wgtun.CreateTUNFromFile(file, mtu)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("tun: create TUN from fd %d: %w", fd, err)
	}
	return dev, nil
}
