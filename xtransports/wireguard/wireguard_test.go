package wireguard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func genWGKeyPair(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	// Clamp per Curve25519 / WireGuard spec.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub[:])
}

func TestNormalizeKey(t *testing.T) {
	var raw [32]byte
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	wantHex := hex.EncodeToString(raw[:])

	cases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "base64 std", input: base64.StdEncoding.EncodeToString(raw[:])},
		{name: "base64 raw", input: base64.RawStdEncoding.EncodeToString(raw[:])},
		{name: "base64 url", input: base64.URLEncoding.EncodeToString(raw[:])},
		{name: "base64 raw url", input: base64.RawURLEncoding.EncodeToString(raw[:])},
		{name: "hex lower", input: wantHex},
		{name: "hex upper with spaces", input: "  " + strings.ToUpper(wantHex) + "\n"},
		{name: "empty", input: "   ", wantErr: true},
		{name: "short hex", input: "abcd", wantErr: true},
		{name: "bad chars", input: "not-a-valid-wireguard-key", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeKey(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != wantHex {
				t.Fatalf("got %q, want %q", got, wantHex)
			}
		})
	}
}

func TestBuildUAPI(t *testing.T) {
	privHex := strings.Repeat("11", 32)
	pubHex := strings.Repeat("22", 32)
	pskHex := strings.Repeat("33", 32)

	uapi, err := BuildUAPI(UAPIConfig{
		PrivateKeyHex:   privHex,
		PublicKeyHex:    pubHex,
		PreSharedKeyHex: pskHex,
		Endpoint:        "198.51.100.1:51820",
		KeepAlive:       25 * time.Second,
		FWMark:          42,
	})
	if err != nil {
		t.Fatalf("BuildUAPI: %v", err)
	}

	for _, want := range []string{
		"private_key=" + privHex + "\n",
		"fwmark=42\n",
		"public_key=" + pubHex + "\n",
		"preshared_key=" + pskHex + "\n",
		"endpoint=198.51.100.1:51820\n",
		"allowed_ip=0.0.0.0/0\n",
		"allowed_ip=::/0\n",
		"persistent_keepalive_interval=25\n",
	} {
		if !strings.Contains(uapi, want) {
			t.Fatalf("UAPI missing %q:\n%s", want, uapi)
		}
	}

	if _, err := BuildUAPI(UAPIConfig{
		PrivateKeyHex: privHex,
		PublicKeyHex:  pubHex,
		AllowedIPs:    []string{"not-a-cidr"},
	}); err == nil {
		t.Fatal("expected error for invalid allowed_ip")
	}
}

func TestRegisterAndControl(t *testing.T) {
	priv, _ := genWGKeyPair(t)
	_, peerPub := genWGKeyPair(t)

	var controlCalls atomic.Int32
	reg := transport.NewRegistry()
	Register(reg)

	for _, typ := range []string{"wireguard", "wg"} {
		controlCalls.Store(0)
		d, err := reg.Build(transport.Spec{
			Type:       typ,
			PrivateKey: priv,
			PublicKey:  peerPub,
			Endpoint:   "127.0.0.1:51820",
			LocalIPs:   []string{"10.10.0.2/32"},
			PacketControl: func(network, address string, c syscall.RawConn) error {
				controlCalls.Add(1)
				return nil
			},
		})
		if err != nil {
			t.Fatalf("reg.Build(%q): %v", typ, err)
		}
		if controlCalls.Load() == 0 {
			t.Fatalf("expected PacketControl to be invoked for %q", typ)
		}
		wgDialer, ok := d.(*Dialer)
		if !ok {
			t.Fatalf("unexpected dialer type %T", d)
		}
		if err := wgDialer.Close(); err != nil {
			t.Fatalf("Close(): %v", err)
		}
		// Idempotent close.
		if err := wgDialer.Close(); err != nil {
			t.Fatalf("second Close(): %v", err)
		}
		if _, err := wgDialer.DialContext(context.Background(), "tcp", "10.10.0.1:80"); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed after Close, got %v", err)
		}
		if _, err := wgDialer.DialPacket(context.Background(), ""); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed from DialPacket after Close, got %v", err)
		}
	}
}

func TestLoopbackHandshakeAndTransfer(t *testing.T) {
	serverPriv, serverPub := genWGKeyPair(t)
	clientPriv, clientPub := genWGKeyPair(t)

	serverPrivHex, err := NormalizeKey(serverPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPubHex, err := NormalizeKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}

	// Start server-side userspace WireGuard peer on loopback.
	serverTUN, serverNet, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.99.0.1")},
		nil,
		1420,
	)
	if err != nil {
		t.Fatalf("server CreateNetTUN: %v", err)
	}
	serverBind := conn.NewDefaultBind()
	serverDev := device.NewDevice(serverTUN, serverBind, device.NewLogger(device.LogLevelSilent, ""))
	defer serverDev.Close()

	// Bind first on an ephemeral port via Up() after setting private_key, then query listen_port.
	if err := serverDev.IpcSet("private_key=" + serverPrivHex + "\n"); err != nil {
		t.Fatalf("server IpcSet private_key: %v", err)
	}
	if err := serverDev.Up(); err != nil {
		t.Fatalf("server Up: %v", err)
	}

	ipcState, err := serverDev.IpcGet()
	if err != nil {
		t.Fatalf("server IpcGet: %v", err)
	}
	var serverPort string
	for _, line := range strings.Split(ipcState, "\n") {
		if strings.HasPrefix(line, "listen_port=") {
			serverPort = strings.TrimPrefix(line, "listen_port=")
			break
		}
	}
	if serverPort == "" || serverPort == "0" {
		t.Fatalf("failed to determine server listen_port from:\n%s", ipcState)
	}

	if err := serverDev.IpcSet(
		"public_key=" + clientPubHex + "\nallowed_ip=10.99.0.2/32\n",
	); err != nil {
		t.Fatalf("server IpcSet peer: %v", err)
	}

	// Start TCP echo listener on server netstack.
	tcpLn, err := serverNet.ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.99.0.1"), Port: 9001})
	if err != nil {
		t.Fatalf("server ListenTCP: %v", err)
	}
	defer tcpLn.Close()

	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Start UDP echo listener on server netstack.
	udpLn, err := serverNet.ListenUDP(&net.UDPAddr{IP: net.ParseIP("10.99.0.1"), Port: 9002})
	if err != nil {
		t.Fatalf("server ListenUDP: %v", err)
	}
	defer udpLn.Close()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := udpLn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpLn.WriteTo(buf[:n], raddr)
		}
	}()

	// Create client Dialer with PacketControl anti-loop hook.
	var controlInvoked atomic.Bool
	client, err := New(transport.Spec{
		PrivateKey: clientPriv,
		PublicKey:  serverPub,
		Endpoint:   "127.0.0.1:" + serverPort,
		LocalIPs:   []string{"10.99.0.2/32"},
		KeepAlive:  15 * time.Second,
		PacketControl: func(network, address string, c syscall.RawConn) error {
			controlInvoked.Store(true)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("client New: %v", err)
	}
	defer client.Close()

	if !controlInvoked.Load() {
		t.Fatal("expected PacketControl to be invoked on client socket")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Test TCP over WireGuard tunnel.
	tcpConn, err := client.DialContext(ctx, "tcp", "10.99.0.1:9001")
	if err != nil {
		t.Fatalf("client DialContext tcp: %v", err)
	}
	defer tcpConn.Close()

	msg := []byte("hello wireguard tcp")
	if _, err := tcpConn.Write(msg); err != nil {
		t.Fatalf("tcp Write: %v", err)
	}
	echoBuf := make([]byte, len(msg))
	if _, err := io.ReadFull(tcpConn, echoBuf); err != nil {
		t.Fatalf("tcp ReadFull: %v", err)
	}
	if !bytes.Equal(echoBuf, msg) {
		t.Fatalf("tcp echo mismatch: got %q, want %q", echoBuf, msg)
	}

	// 2. Test UDP via DialPacket over WireGuard tunnel.
	pc, err := client.DialPacket(ctx, "")
	if err != nil {
		t.Fatalf("client DialPacket: %v", err)
	}
	defer pc.Close()

	udpMsg := []byte("hello wireguard udp")
	dst := &net.UDPAddr{IP: net.ParseIP("10.99.0.1"), Port: 9002}
	if _, err := pc.WriteTo(udpMsg, dst); err != nil {
		t.Fatalf("udp WriteTo: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	rbuf := make([]byte, 128)
	n, _, err := pc.ReadFrom(rbuf)
	if err != nil {
		t.Fatalf("udp ReadFrom: %v", err)
	}
	if !bytes.Equal(rbuf[:n], udpMsg) {
		t.Fatalf("udp echo mismatch: got %q, want %q", rbuf[:n], udpMsg)
	}
}
