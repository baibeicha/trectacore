//go:build !linux

package tun

import (
	"os"
	"path/filepath"
	"runtime"
)

// Diagnose reports TUN platform readiness, binary path/privilege status, and actionable fixes.
func Diagnose() Diagnostic {
	exe, _ := os.Executable()
	realExe := exe
	if exe != "" {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			realExe = resolved
		}
	}
	d := baseDiagnostic(exe, realExe)
	if runtime.GOOS == "windows" {
		if path, ok := FindWintunDLL(); ok {
			d.TunDeviceOK = true
			d.SymlinkTarget = path
			d.Ready = true
			return d
		}
		d.Issues = append(d.Issues, "wintun.dll not found locally (auto-downloaded on start --tun or run `trecta tun install-wintun`)")
		d.Hints = append(d.Hints, "Run `trecta tun install-wintun` or run `trecta start --tun` as Administrator")
		return d
	}
	d.Issues = append(d.Issues, "TUN OS route configuration is unsupported on "+runtime.GOOS)
	return d
}
