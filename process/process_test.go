package process

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLookupByConnRealTCP(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skipf("unsupported OS %s", runtime.GOOS)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer clientConn.Close()

	serverConn := <-accepted
	defer serverConn.Close()

	localAP := netip.MustParseAddrPort(clientConn.LocalAddr().String())
	remoteAP := netip.MustParseAddrPort(clientConn.RemoteAddr().String())

	info, ok := LookupByConn(localAP, remoteAP, "tcp")
	if !ok {
		t.Fatalf("expected LookupByConn to succeed for %s -> %s", localAP, remoteAP)
	}
	if info.PID != uint32(os.Getpid()) {
		t.Fatalf("expected PID %d, got %d", os.Getpid(), info.PID)
	}
	if info.Name == "" {
		t.Fatalf("expected non-empty process Name, got %+v", info)
	}
	if info.Path == "" {
		t.Fatalf("expected non-empty process Path, got %+v", info)
	}

	// Second call should hit the PID->path cache cleanly.
	info2, ok := LookupByConn(localAP, remoteAP, "tcp4")
	if !ok || info2 != info {
		t.Fatalf("expected cached Info %+v, got %+v (ok=%v)", info, info2, ok)
	}
}

func TestListRunning(t *testing.T) {
	procs, err := ListRunning()
	if err != nil {
		t.Fatalf("ListRunning: %v", err)
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		if len(procs) != 0 {
			t.Fatalf("expected empty list on %s, got %d", runtime.GOOS, len(procs))
		}
		return
	}
	if len(procs) == 0 {
		t.Fatal("expected non-empty process list")
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	exeBase := strings.ToLower(filepath.Base(exePath))

	seen := make(map[string]struct{}, len(procs))
	foundSelf := false
	for i, p := range procs {
		if p.PID == 0 {
			t.Fatalf("unexpected PID 0 at index %d (%+v)", i, p)
		}
		if p.Name == "" {
			t.Fatalf("unexpected empty Name at index %d (%+v)", i, p)
		}
		key := strings.ToLower(p.Name)
		if _, dup := seen[key]; dup {
			t.Fatalf("duplicate process name %q", p.Name)
		}
		seen[key] = struct{}{}
		if i > 0 {
			prevKey := strings.ToLower(procs[i-1].Name)
			if prevKey > key {
				t.Fatalf("processes not sorted case-insensitively: %q before %q", procs[i-1].Name, p.Name)
			}
		}
		if key == exeBase || (p.Path != "" && strings.EqualFold(filepath.Base(p.Path), exeBase)) || key == "go" || key == "go.exe" {
			foundSelf = true
		}
	}
	if !foundSelf {
		t.Fatalf("expected current test executable %q or go process in ListRunning() output", exeBase)
	}
}

func BenchmarkLookupByConnRealTCP(b *testing.B) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		b.Skipf("unsupported OS %s", runtime.GOOS)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	done := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			done <- c
		}
	}()
	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatalf("dial: %v", err)
	}
	defer clientConn.Close()
	serverConn := <-done
	defer serverConn.Close()

	localAP := netip.MustParseAddrPort(clientConn.LocalAddr().String())
	remoteAP := netip.MustParseAddrPort(clientConn.RemoteAddr().String())

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		info, ok := LookupByConn(localAP, remoteAP, "tcp4")
		if !ok || info.PID == 0 {
			b.Fatalf("LookupByConn failed: ok=%v info=%+v", ok, info)
		}
	}
}
