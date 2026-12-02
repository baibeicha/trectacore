package process

import (
	"net"
	"net/netip"
	"os"
	"runtime"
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
