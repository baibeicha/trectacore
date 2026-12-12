package transport_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/httpproxy"
	"github.com/baibeicha/trectacore/transport/socks5"
)

func TestDirectDialerLocalAddrTCPAndUDP(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		conn, err := tcpLn.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	udpPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer udpPC.Close()

	dd, err := transport.NewDirectDialer(transport.Spec{
		LocalAddr: "127.0.0.1",
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewDirectDialer: %v", err)
	}

	ctx := context.Background()
	tcpConn, err := dd.DialContext(ctx, "tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("DialContext tcp with LocalAddr failed: %v", err)
	}
	_ = tcpConn.Close()

	udpConn, err := dd.DialContext(ctx, "udp", udpPC.LocalAddr().String())
	if err != nil {
		t.Fatalf("DialContext udp with LocalAddr failed: %v", err)
	}
	_ = udpConn.Close()
}

func TestDirectDialerDialPacketSSRFAndControl(t *testing.T) {
	guard, err := ssrf.NewGuard(ssrf.Policy{
		DenyPrivateNetworks: true,
		DenyPorts:           []uint16{25},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	var controlCalls atomic.Int32
	dd, err := transport.NewDirectDialer(transport.Spec{
		Guard: guard,
		PacketControl: func(network, address string, c syscall.RawConn) error {
			controlCalls.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewDirectDialer: %v", err)
	}

	ctx := context.Background()
	for _, blocked := range []string{"127.0.0.1:53", "169.254.169.254:80", "[fd20:ce::254]:53", "1.1.1.1:25"} {
		if pc, err := dd.DialPacket(ctx, blocked); !errors.Is(err, ssrf.ErrBlocked) {
			if pc != nil {
				_ = pc.Close()
			}
			t.Errorf("DialPacket(%q) = %v, want ssrf.ErrBlocked", blocked, err)
		}
	}

	pc, err := dd.DialPacket(ctx, "8.8.8.8:53")
	if err != nil {
		t.Fatalf("DialPacket(8.8.8.8:53) unexpected error: %v", err)
	}
	_ = pc.Close()
	if controlCalls.Load() == 0 {
		t.Fatal("expected PacketControl to be invoked on DialPacket")
	}
}

func TestListenConfigWithReusePort(t *testing.T) {
	lc := transport.ListenConfigWithReusePort()
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenConfigWithReusePort.Listen: %v", err)
	}
	_ = ln.Close()
}

func TestNewFromSpecPreservesControlWithoutResolver(t *testing.T) {
	sentinel := errors.New("control-hook-invoked")

	t.Run("httpproxy", func(t *testing.T) {
		var called atomic.Bool
		d, err := httpproxy.NewFromSpec(transport.Spec{
			Type: "http",
			Addr: "127.0.0.1:8080",
			Control: func(network, address string, c syscall.RawConn) error {
				called.Store(true)
				return sentinel
			},
		})
		if err != nil {
			t.Fatalf("httpproxy.NewFromSpec: %v", err)
		}
		_, err = d.DialContext(context.Background(), "tcp", "1.1.1.1:80")
		if !called.Load() || !errors.Is(err, sentinel) {
			t.Fatalf("expected Control to be preserved without Resolver; called=%v err=%v", called.Load(), err)
		}
	})

	t.Run("socks5", func(t *testing.T) {
		var called atomic.Bool
		d, err := socks5.NewFromSpec(transport.Spec{
			Type: "socks5",
			Addr: "127.0.0.1:1080",
			Control: func(network, address string, c syscall.RawConn) error {
				called.Store(true)
				return sentinel
			},
		})
		if err != nil {
			t.Fatalf("socks5.NewFromSpec: %v", err)
		}
		_, err = d.DialContext(context.Background(), "tcp", "1.1.1.1:80")
		if !called.Load() || !errors.Is(err, sentinel) {
			t.Fatalf("expected Control to be preserved without Resolver; called=%v err=%v", called.Load(), err)
		}
	})
}
