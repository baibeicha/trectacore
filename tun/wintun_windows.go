//go:build windows

package tun

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// Official WireGuard Wintun 0.14.1 distribution archive and verified SHA-256 checksums.
	WintunVersion   = "0.14.1"
	WintunZipURL    = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	wintunZipSHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
	maxWintunZipSz  = 16 << 20 // 16 MiB safety bound
)

var wintunArchInfo = map[string]struct {
	zipPath string
	sha256  string
}{
	"amd64": {
		zipPath: "wintun/bin/amd64/wintun.dll",
		sha256:  "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
	},
	"arm64": {
		zipPath: "wintun/bin/arm64/wintun.dll",
		sha256:  "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
	},
	"386": {
		zipPath: "wintun/bin/x86/wintun.dll",
		sha256:  "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931",
	},
}

// WintunOptions customizes Wintun DLL discovery and installation.
type WintunOptions struct {
	ExeDir    string
	CacheDir  string
	ZipURL    string
	ZipSHA256 string
	DLLSHA256 string
	Arch      string
	Client    *http.Client
	Force     bool
}

// EnsureWintunDLL locates wintun.dll next to the running executable or in System32.
// If missing, it checks the verified trecta cache and copies it next to the executable;
// if still absent, it downloads the official Wintun 0.14.1 release, verifies SHA-256
// checksums of both the archive and extracted DLL, caches it, and places a copy next
// to the executable so golang.zx2c4.com/wintun loads it automatically.
func EnsureWintunDLL(ctx context.Context) (string, error) {
	return InstallWintun(ctx, WintunOptions{})
}

// FindWintunDLL checks standard search locations (executable directory, System32,
// and the verified trecta cache) without performing any network download.
func FindWintunDLL() (string, bool) {
	exeDLL, cacheDLL, _ := resolveWintunPaths("", "")
	if exeDLL != "" && fileExists(exeDLL) {
		return exeDLL, true
	}
	if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
		sysDLL := filepath.Join(sysRoot, "System32", "wintun.dll")
		if fileExists(sysDLL) {
			return sysDLL, true
		}
	}
	if fileExists(cacheDLL) {
		if meta, ok := wintunArchInfo[runtime.GOARCH]; !ok || verifyFileSHA256(cacheDLL, meta.sha256) == nil {
			return cacheDLL, true
		}
	}
	return "", false
}

func resolveWintunPaths(exeDir, cacheDir string) (exeDLL, cacheDLL, resolvedExeDir string) {
	if exeDir == "" {
		if exePath, err := os.Executable(); err == nil {
			exeDir = filepath.Dir(exePath)
		}
	}
	if cacheDir == "" {
		if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
			cacheDir = filepath.Join(localApp, "trecta", "bin")
		} else if exeDir != "" {
			cacheDir = exeDir
		} else {
			cacheDir = "."
		}
	}
	if exeDir != "" {
		exeDLL = filepath.Join(exeDir, "wintun.dll")
	}
	cacheDLL = filepath.Join(cacheDir, "wintun.dll")
	return exeDLL, cacheDLL, exeDir
}

// InstallWintun installs or verifies wintun.dll using the supplied options.
func InstallWintun(ctx context.Context, opts WintunOptions) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	arch := opts.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	meta, ok := wintunArchInfo[arch]
	if !ok {
		return "", fmt.Errorf("tun: unsupported Windows architecture %q for wintun.dll", arch)
	}

	zipURL := opts.ZipURL
	if zipURL == "" {
		zipURL = WintunZipURL
	}
	expectedZipHash := strings.ToLower(strings.TrimSpace(opts.ZipSHA256))
	if expectedZipHash == "" && zipURL == WintunZipURL {
		expectedZipHash = wintunZipSHA256
	}
	expectedDLLHash := strings.ToLower(strings.TrimSpace(opts.DLLSHA256))
	if expectedDLLHash == "" && opts.ZipURL == "" {
		expectedDLLHash = meta.sha256
	}

	exeDLL, cacheDLL, _ := resolveWintunPaths(opts.ExeDir, opts.CacheDir)

	if !opts.Force {
		if exeDLL != "" && fileExists(exeDLL) {
			return exeDLL, nil
		}
		if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
			sysDLL := filepath.Join(sysRoot, "System32", "wintun.dll")
			if fileExists(sysDLL) {
				return sysDLL, nil
			}
		}
		if fileExists(cacheDLL) && (expectedDLLHash == "" || verifyFileSHA256(cacheDLL, expectedDLLHash) == nil) {
			if exeDLL != "" && !samePath(cacheDLL, exeDLL) {
				if err := copyFileAtomic(cacheDLL, exeDLL); err == nil {
					return exeDLL, nil
				}
			}
			return cacheDLL, nil
		}
	}

	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, zipURL, nil)
	if err != nil {
		return "", fmt.Errorf("tun: build wintun request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("tun: download wintun from %s: %w", zipURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("tun: download wintun failed: HTTP %d", resp.StatusCode)
	}

	zipBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxWintunZipSz+1))
	if err != nil {
		return "", fmt.Errorf("tun: read wintun archive: %w", err)
	}
	if len(zipBytes) > maxWintunZipSz {
		return "", errors.New("tun: wintun archive exceeds maximum allowed size")
	}

	if expectedZipHash != "" {
		gotZipHash := sha256Hex(zipBytes)
		if gotZipHash != expectedZipHash {
			return "", fmt.Errorf("tun: wintun zip sha256 mismatch: got %s, want %s", gotZipHash, expectedZipHash)
		}
	}

	dllBytes, err := extractZipFile(zipBytes, meta.zipPath)
	if err != nil {
		return "", err
	}
	if expectedDLLHash != "" {
		gotDLLHash := sha256Hex(dllBytes)
		if gotDLLHash != expectedDLLHash {
			return "", fmt.Errorf("tun: wintun.dll (%s) sha256 mismatch: got %s, want %s", arch, gotDLLHash, expectedDLLHash)
		}
	}

	if err := writeFileAtomic(cacheDLL, dllBytes, 0o755); err != nil {
		return "", fmt.Errorf("tun: write cached wintun.dll: %w", err)
	}
	if exeDLL != "" && !samePath(cacheDLL, exeDLL) {
		if err := writeFileAtomic(exeDLL, dllBytes, 0o755); err == nil {
			return exeDLL, nil
		}
	}
	return cacheDLL, nil
}

func ensureWintun(ctx context.Context) (string, error) {
	return EnsureWintunDLL(ctx)
}

func extractZipFile(zipBytes []byte, target string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, fmt.Errorf("tun: parse wintun zip: %w", err)
	}
	for _, f := range zr.File {
		if strings.EqualFold(filepath.ToSlash(f.Name), target) {
			rc, err := f.Open()
			if err != nil {
				return nil, fmt.Errorf("tun: open %s in zip: %w", target, err)
			}
			defer rc.Close()
			data, err := io.ReadAll(io.LimitReader(rc, maxWintunZipSz))
			if err != nil {
				return nil, fmt.Errorf("tun: read %s from zip: %w", target, err)
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("tun: %s not found in wintun archive", target)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func verifyFileSHA256(path, expected string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if got := sha256Hex(data); got != expected {
		return fmt.Errorf("sha256 mismatch: %s != %s", got, expected)
	}
	return nil
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func copyFileAtomic(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeFileAtomic(dst, data, 0o755)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func samePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	return strings.EqualFold(ca, cb)
}
