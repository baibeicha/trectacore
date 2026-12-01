//go:build !windows

package tun

import "context"

const WintunVersion = "0.14.1"

// FindWintunDLL reports false on non-Windows platforms where wintun.dll is not used.
func FindWintunDLL() (string, bool) {
	return "", false
}

// EnsureWintunDLL is a no-op on non-Windows platforms.
func EnsureWintunDLL(context.Context) (string, error) {
	return "", nil
}

func ensureWintun(context.Context) (string, error) {
	return "", nil
}
