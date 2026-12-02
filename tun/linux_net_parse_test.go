package tun

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLinuxDefaultGatewayAndDNSHelpers(t *testing.T) {
	ipOut := `default via 192.168.2.1 dev wlan0 metric 600
default via 10.10.0.1 dev enp3s0 metric 100
default dev trecta0 metric 1
`
	gw, dev, ok := parseLinuxDefaultGateway(ipOut, "trecta0")
	if !ok || gw != "10.10.0.1" || dev != "enp3s0" {
		t.Fatalf("parseLinuxDefaultGateway = (%q, %q, %v), want (10.10.0.1, enp3s0, true)", gw, dev, ok)
	}

	p := netip.MustParsePrefix("198.18.0.1/15")
	if got := resolveTUNServerDNSIP(p, ""); got != "198.18.0.2" {
		t.Fatalf("resolveTUNServerDNSIP = %q, want 198.18.0.2", got)
	}
	if got := resolveTUNServerDNSIP(p, " 198.18.0.5 "); got != "198.18.0.5" {
		t.Fatalf("explicit resolveTUNServerDNSIP = %q, want 198.18.0.5", got)
	}

	if !shouldUseSystemdResolved(true, "/run/systemd/resolve/stub-resolv.conf", "nameserver 1.1.1.1\n") {
		t.Fatal("expected systemd symlink with healthy resolvectl to use systemd-resolved")
	}
	if !shouldUseSystemdResolved(true, "", "# comment\nnameserver 127.0.0.53\n") {
		t.Fatal("expected 127.0.0.53 with healthy resolvectl to use systemd-resolved")
	}
	if shouldUseSystemdResolved(true, "", "nameserver 8.8.8.8\n") {
		t.Fatal("static resolv.conf without 127.0.0.53 must not assume systemd-resolved")
	}
	if shouldUseSystemdResolved(false, "/run/systemd/resolve/stub-resolv.conf", "nameserver 127.0.0.53\n") {
		t.Fatal("unhealthy resolvectl must fall back to resolv.conf override")
	}
}

func TestResolvConfOverrideBackupAndRestore(t *testing.T) {
	dir := t.TempDir()
	resolvPath := filepath.Join(dir, "resolv.conf")
	backupPath := filepath.Join(dir, "resolv.bak")

	orig := "search local\nnameserver 192.168.1.1\n"
	if err := os.WriteFile(resolvPath, []byte(orig), 0o644); err != nil {
		t.Fatalf("write original resolv.conf: %v", err)
	}

	if err := applyResolvConfOverride(resolvPath, backupPath, "trecta0", "198.18.0.2"); err != nil {
		t.Fatalf("applyResolvConfOverride: %v", err)
	}
	got, err := os.ReadFile(resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !isManagedResolvConf(string(got)) || !strings.Contains(string(got), "nameserver 198.18.0.2") {
		t.Fatalf("unexpected managed resolv.conf:\n%s", string(got))
	}

	// Re-applying after a crash restart must preserve the original backup content.
	if err := applyResolvConfOverride(resolvPath, backupPath, "trecta0", "198.18.0.3"); err != nil {
		t.Fatalf("second applyResolvConfOverride: %v", err)
	}
	if err := restoreResolvConfOverride(resolvPath, backupPath); err != nil {
		t.Fatalf("restoreResolvConfOverride: %v", err)
	}
	restored, err := os.ReadFile(resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != orig {
		t.Fatalf("restored resolv.conf = %q, want %q", string(restored), orig)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup file removed after restore, err=%v", err)
	}
}
