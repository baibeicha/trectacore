//go:build windows

package tun

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildMockWintunZip(t *testing.T, dllPayload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range []string{
		"wintun/bin/amd64/wintun.dll",
		"wintun/bin/arm64/wintun.dll",
		"wintun/bin/x86/wintun.dll",
	} {
		w, err := zw.Create(p)
		if err != nil {
			t.Fatalf("zip create %s: %v", p, err)
		}
		if _, err := w.Write(dllPayload); err != nil {
			t.Fatalf("zip write %s: %v", p, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestInstallWintunVerifiedDownloadAndCache(t *testing.T) {
	payload := []byte("mock-signed-wintun-dll-content")
	zipBytes := buildMockWintunZip(t, payload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(zipBytes)
	}))
	defer srv.Close()

	exeDir := filepath.Join(t.TempDir(), "exe")
	cacheDir := filepath.Join(t.TempDir(), "cache")

	path, err := InstallWintun(context.Background(), WintunOptions{
		ExeDir:    exeDir,
		CacheDir:  cacheDir,
		ZipURL:    srv.URL,
		ZipSHA256: sha256Hex(zipBytes),
		DLLSHA256: sha256Hex(payload),
		Arch:      "amd64",
		Client:    srv.Client(),
	})
	if err != nil {
		t.Fatalf("InstallWintun: %v", err)
	}
	if !strings.HasPrefix(path, exeDir) {
		t.Fatalf("expected installed path inside exeDir %q, got %q", exeDir, path)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("unexpected dll bytes: err=%v len=%d", err, len(got))
	}

	// Verify hash mismatch is strictly rejected.
	_, err = InstallWintun(context.Background(), WintunOptions{
		ExeDir:    t.TempDir(),
		CacheDir:  t.TempDir(),
		ZipURL:    srv.URL,
		ZipSHA256: strings.Repeat("0", 64),
		Arch:      "amd64",
		Client:    srv.Client(),
		Force:     true,
	})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got %v", err)
	}
}
