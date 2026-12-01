package chain

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/httpproxy"
	"github.com/baibeicha/trectacore/transport/socks5"
)

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startCountingHTTPProxy(t *testing.T, hits *atomic.Int32, reject bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				hits.Add(1)
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if reject {
					_, _ = client.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
					return
				}
				up, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
				if err != nil {
					_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer up.Close()
				_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				errCh := make(chan error, 2)
				go func() { _, e := io.Copy(up, br); errCh <- e }()
				go func() { _, e := io.Copy(client, up); errCh <- e }()
				<-errCh
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startCountingSOCKS5(t *testing.T, hits *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				hits.Add(1)
				var head [2]byte
				if _, err := io.ReadFull(client, head[:]); err != nil {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := io.ReadFull(client, methods); err != nil {
					return
				}
				_, _ = client.Write([]byte{0x05, 0x00})

				var reqHead [4]byte
				if _, err := io.ReadFull(client, reqHead[:]); err != nil {
					return
				}
				var host string
				switch reqHead[3] {
				case 0x01:
					var b [4]byte
					_, _ = io.ReadFull(client, b[:])
					host = netip.AddrFrom4(b).String()
				case 0x03:
					var l [1]byte
					_, _ = io.ReadFull(client, l[:])
					dom := make([]byte, int(l[0]))
					_, _ = io.ReadFull(client, dom)
					host = string(dom)
				case 0x04:
					var b [16]byte
					_, _ = io.ReadFull(client, b[:])
					host = netip.AddrFrom16(b).String()
				}
				var portBuf [2]byte
				_, _ = io.ReadFull(client, portBuf[:])
				port := binary.BigEndian.Uint16(portBuf[:])
				target := net.JoinHostPort(host, strconv.Itoa(int(port)))

				up, err := net.DialTimeout("tcp", target, 2*time.Second)
				if err != nil {
					_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = client.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				errCh := make(chan error, 2)
				go func() { _, e := io.Copy(up, client); errCh <- e }()
				go func() { _, e := io.Copy(client, up); errCh <- e }()
				<-errCh
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestChainSOCKS5ToHTTPProxyToTarget(t *testing.T) {
	echoAddr := startEchoServer(t)
	var socksHits, httpHits atomic.Int32
	socksAddr := startCountingSOCKS5(t, &socksHits)
	httpAddr := startCountingHTTPProxy(t, &httpHits, false)

	s5, err := socks5.New(socks5.Config{Addr: socksAddr})
	if err != nil {
		t.Fatal(err)
	}
	hp, err := httpproxy.New(httpproxy.Config{Addr: httpAddr})
	if err != nil {
		t.Fatal(err)
	}

	ch, err := New(
		Hop{Addr: socksAddr, Dialer: s5},
		Hop{Addr: httpAddr, Dialer: hp},
	)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := ch.DialContext(context.Background(), "tcp", echoAddr)
	if err != nil {
		t.Fatalf("Chain.DialContext: %v", err)
	}
	defer conn.Close()

	msg := "multi-hop-chain-works"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("got %q, want %q", string(buf), msg)
	}

	if socksHits.Load() != 1 || httpHits.Load() != 1 {
		t.Fatalf("expected 1 hit each, got socks=%d http=%d", socksHits.Load(), httpHits.Load())
	}
}

type trackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

type trackingDialer struct {
	inner transport.Dialer
	last  *trackingConn
}

func (d *trackingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := d.inner.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tc := &trackingConn{Conn: c}
	d.last = tc
	return tc, nil
}

type failingConnDialer struct{}

func (failingConnDialer) DialOnConn(context.Context, net.Conn, string, string) (net.Conn, error) {
	return nil, errors.New("hop failed")
}

func TestChainClosesIntermediateConnOnError(t *testing.T) {
	echoAddr := startEchoServer(t)
	var httpHits atomic.Int32
	httpAddr := startCountingHTTPProxy(t, &httpHits, false)

	hp, err := httpproxy.New(httpproxy.Config{Addr: httpAddr})
	if err != nil {
		t.Fatal(err)
	}
	td := &trackingDialer{inner: hp}

	ch, err := New(
		Hop{Addr: httpAddr, Dialer: td},
		Hop{Addr: echoAddr, ConnDialer: failingConnDialer{}},
	)
	if err != nil {
		t.Fatal(err)
	}

	c, err := ch.DialContext(context.Background(), "tcp", "127.0.0.1:1234")
	if err == nil {
		_ = c.Close()
		t.Fatal("expected error from failing hop")
	}
	if td.last == nil || !td.last.closed.Load() {
		t.Fatal("expected intermediate connection from hop 0 to be closed on hop 1 failure")
	}
}

func TestChainValidation(t *testing.T) {
	if _, err := New(); err == nil {
		t.Fatal("expected error for empty chain")
	}
	if _, err := New(Hop{}); err == nil {
		t.Fatal("expected error for nil first hop Dialer")
	}
	if _, err := New(
		Hop{Dialer: transport.BlockDialer{}},
		Hop{Addr: "127.0.0.1:1080", Dialer: transport.BlockDialer{}},
	); err == nil {
		t.Fatal("expected error for hop without ConnDialer")
	}
}
