package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
)

func startTCPEchoServer(t *testing.T, network, addr string) string {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("Listen(%s, %s): %v", network, addr, err)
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

func startUDPEchoServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], peer)
		}
	}()
	return pc.LocalAddr().String()
}

type mockSOCKS5Server struct {
	addr         string
	requireUser  string
	requirePass  string
	domainMapped string // if set, maps domain targets to this host:port
}

func startMockSOCKS5(t *testing.T, user, pass, domainMapped string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := &mockSOCKS5Server{
		addr:         ln.Addr().String(),
		requireUser:  user,
		requirePass:  pass,
		domainMapped: domainMapped,
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(t, c)
		}
	}()

	return srv.addr
}

func (s *mockSOCKS5Server) handleConn(t *testing.T, c net.Conn) {
	defer c.Close()

	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return
	}
	if head[0] != socksVersion {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	wantMethod := byte(authNone)
	if s.requireUser != "" || s.requirePass != "" {
		wantMethod = authUserPass
	}
	hasMethod := false
	for _, m := range methods {
		if m == wantMethod {
			hasMethod = true
			break
		}
	}
	if !hasMethod {
		_, _ = c.Write([]byte{socksVersion, authNoAcceptable})
		return
	}
	_, _ = c.Write([]byte{socksVersion, wantMethod})

	if wantMethod == authUserPass {
		var uhead [2]byte
		if _, err := io.ReadFull(c, uhead[:]); err != nil {
			return
		}
		uname := make([]byte, int(uhead[1]))
		if _, err := io.ReadFull(c, uname); err != nil {
			return
		}
		var plen [1]byte
		if _, err := io.ReadFull(c, plen[:]); err != nil {
			return
		}
		passwd := make([]byte, int(plen[0]))
		if _, err := io.ReadFull(c, passwd); err != nil {
			return
		}
		if string(uname) != s.requireUser || string(passwd) != s.requirePass {
			_, _ = c.Write([]byte{userPassVersion, 0x01})
			return
		}
		_, _ = c.Write([]byte{userPassVersion, 0x00})
	}

	var reqHead [4]byte
	if _, err := io.ReadFull(c, reqHead[:]); err != nil {
		return
	}
	dstAddr, err := readSocksAddr(c, reqHead[3])
	if err != nil {
		return
	}

	switch reqHead[1] {
	case cmdConnect:
		dialTarget := dstAddr
		if reqHead[3] == atypDomain && s.domainMapped != "" {
			dialTarget = s.domainMapped
		}
		up, err := net.DialTimeout("tcp", dialTarget, 2*time.Second)
		if err != nil {
			_, _ = c.Write([]byte{socksVersion, 0x05, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte{socksVersion, 0x00, 0x00, atypIPv4, 127, 0, 0, 1, 0, 0})

		errCh := make(chan error, 2)
		go func() {
			_, e := io.Copy(up, c)
			errCh <- e
		}()
		go func() {
			_, e := io.Copy(c, up)
			errCh <- e
		}()
		<-errCh

	case cmdUDPAssociate:
		relay, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			_, _ = c.Write([]byte{socksVersion, 0x01, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
			return
		}
		defer relay.Close()

		_, portStr, _ := net.SplitHostPort(relay.LocalAddr().String())
		port, _ := strconv.Atoi(portStr)
		reply := []byte{socksVersion, 0x00, 0x00, atypIPv4, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(reply[8:10], uint16(port))
		_, _ = c.Write(reply)

		go func() {
			buf := make([]byte, 65535)
			var clientAddr net.Addr
			for {
				n, peer, err := relay.ReadFrom(buf)
				if err != nil {
					return
				}
				// Check if packet is from client (has SOCKS5 UDP header) or from target
				if n >= 4 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && (buf[3] == atypIPv4 || buf[3] == atypIPv6 || buf[3] == atypDomain) {
					if target, payload, err := decodeUDPPacket(buf[:n]); err == nil {
						clientAddr = peer
						udpTarget, err := net.ResolveUDPAddr("udp", target.String())
						if err == nil {
							_, _ = relay.WriteTo(payload, udpTarget)
						}
						continue
					}
				}
				if clientAddr != nil {
					encodedPeer, err := encodeSocksAddr(peer.String())
					if err == nil {
						resp := make([]byte, 3+len(encodedPeer)+n)
						copy(resp[3:], encodedPeer)
						copy(resp[3+len(encodedPeer):], buf[:n])
						_, _ = relay.WriteTo(resp, clientAddr)
					}
				}
			}
		}()

		// Keep control connection open until client closes
		_, _ = io.Copy(io.Discard, c)
	}
}

func assertEchoConn(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("got %q, want %q", string(buf), msg)
	}
}

func TestSOCKS5ConnectAndAuth(t *testing.T) {
	echoV4 := startTCPEchoServer(t, "tcp4", "127.0.0.1:0")

	t.Run("NoAuth_IPv4_And_Domain", func(t *testing.T) {
		proxyAddr := startMockSOCKS5(t, "", "", echoV4)
		d, err := New(Config{Addr: proxyAddr})
		if err != nil {
			t.Fatal(err)
		}
		c1, err := d.DialContext(context.Background(), "tcp", echoV4)
		if err != nil {
			t.Fatalf("DialContext IPv4: %v", err)
		}
		defer c1.Close()
		assertEchoConn(t, c1, "socks5-ipv4")

		c2, err := d.DialContext(context.Background(), "tcp", "echo.internal:9000")
		if err != nil {
			t.Fatalf("DialContext Domain: %v", err)
		}
		defer c2.Close()
		assertEchoConn(t, c2, "socks5-domain")
	})

	t.Run("IPv6_Address_Encoding", func(t *testing.T) {
		encoded, err := encodeSocksAddr("[::1]:8080")
		if err != nil {
			t.Fatal(err)
		}
		if encoded[0] != atypIPv6 || len(encoded) != 1+16+2 {
			t.Fatalf("unexpected IPv6 encoding: %v", encoded)
		}
		// Also test live IPv6 if loopback ::1 is available
		ln, err := net.Listen("tcp6", "[::1]:0")
		if err == nil {
			_ = ln.Close()
			echoV6 := startTCPEchoServer(t, "tcp6", "[::1]:0")
			proxyAddr := startMockSOCKS5(t, "", "", "")
			d, _ := New(Config{Addr: proxyAddr})
			c, err := d.DialContext(context.Background(), "tcp", echoV6)
			if err != nil {
				t.Fatalf("DialContext IPv6: %v", err)
			}
			defer c.Close()
			assertEchoConn(t, c, "socks5-ipv6")
		}
	})

	t.Run("UserPassAuth", func(t *testing.T) {
		proxyAddr := startMockSOCKS5(t, "bob", "hunter2", "")
		d, err := New(Config{Addr: "socks5://bob:hunter2@" + proxyAddr})
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.DialContext(context.Background(), "tcp", echoV4)
		if err != nil {
			t.Fatalf("DialContext UserPass: %v", err)
		}
		defer c.Close()
		assertEchoConn(t, c, "socks5-userpass")

		bad, _ := New(Config{Addr: proxyAddr, Username: "bob", Password: "wrong"})
		if bc, err := bad.DialContext(context.Background(), "tcp", echoV4); err == nil {
			_ = bc.Close()
			t.Fatal("expected auth failure")
		}
	})

	t.Run("DialOnConn_And_Registry", func(t *testing.T) {
		proxyAddr := startMockSOCKS5(t, "", "", "")
		raw, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		d, _ := New(Config{Addr: proxyAddr})
		c, err := d.DialOnConn(context.Background(), raw, "tcp", echoV4)
		if err != nil {
			_ = raw.Close()
			t.Fatalf("DialOnConn: %v", err)
		}
		defer c.Close()
		assertEchoConn(t, c, "socks5-dial-on-conn")

		reg := transport.NewRegistry()
		Register(reg)
		built, err := reg.Build(transport.Spec{Type: "socks5", Addr: proxyAddr})
		if err != nil {
			t.Fatalf("Registry.Build: %v", err)
		}
		c2, err := built.DialContext(context.Background(), "tcp", echoV4)
		if err != nil {
			t.Fatalf("built.DialContext: %v", err)
		}
		defer c2.Close()
		assertEchoConn(t, c2, "socks5-registry")
	})
}

func TestSOCKS5UDPAssociate(t *testing.T) {
	udpEcho := startUDPEchoServer(t)
	proxyAddr := startMockSOCKS5(t, "", "", "")

	d, err := New(Config{Addr: proxyAddr})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("PacketConn", func(t *testing.T) {
		pc, err := d.UDPAssociate(context.Background())
		if err != nil {
			t.Fatalf("UDPAssociate: %v", err)
		}
		defer pc.Close()

		target, err := net.ResolveUDPAddr("udp", udpEcho)
		if err != nil {
			t.Fatal(err)
		}
		msg := []byte("hello-udp-packetconn")
		if _, err := pc.WriteTo(msg, target); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1024)
		n, src, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if string(buf[:n]) != string(msg) {
			t.Fatalf("got %q, want %q", string(buf[:n]), string(msg))
		}
		if src == nil || src.String() != netip.MustParseAddrPort(udpEcho).String() {
			t.Fatalf("unexpected src addr %v, want %s", src, udpEcho)
		}
	})

	t.Run("DialContext_UDP", func(t *testing.T) {
		conn, err := d.DialContext(context.Background(), "udp", udpEcho)
		if err != nil {
			t.Fatalf("DialContext udp: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		assertEchoConn(t, conn, "hello-udp-dialcontext")
	})
}
