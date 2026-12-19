package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type mockMasqueServer struct {
	addr     string
	server   *http3.Server
	ln       *quic.Listener
	udpConn  net.PacketConn
	connsMu  sync.Mutex
	conns    []*quic.Conn
	connHits atomic.Int64
}

func startMockMasqueServer(t *testing.T, enableDatagrams bool, expectedBearer string) *mockMasqueServer {
	t.Helper()

	tlsCfg := generateTestTLSConfig(t)
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}

	quicCfg := &quic.Config{
		EnableDatagrams: enableDatagrams,
	}
	ln, err := quic.Listen(udpConn, tlsCfg, quicCfg)
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("quic.Listen: %v", err)
	}

	ms := &mockMasqueServer{
		addr:    ln.Addr().String(),
		ln:      ln,
		udpConn: udpConn,
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectedBearer != "" {
			if got := r.Header.Get("Proxy-Authorization"); got != "Bearer "+expectedBearer {
				http.Error(w, "unauthorized", http.StatusProxyAuthRequired)
				return
			}
		}
		if r.Method != http.MethodConnect {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		switch r.Proto {
		case "", "HTTP/3.0":
			// Standard HTTP/3 CONNECT (TCP stream)
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			str := w.(http3.HTTPStreamer).HTTPStream()
			defer str.Close()
			buf := make([]byte, 4096)
			for {
				n, err := str.Read(buf)
				if n > 0 {
					if _, werr := str.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}

		case "connect-udp":
			if !strings.HasPrefix(r.URL.Path, "/.well-known/masque/udp/") {
				http.Error(w, "bad path", http.StatusBadRequest)
				return
			}
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			str := w.(http3.HTTPStreamer).HTTPStream()
			defer str.Close()

			if enableDatagrams {
				for {
					raw, err := str.ReceiveDatagram(r.Context())
					if err != nil {
						return
					}
					ctxID, data, err := ParseDatagramPayload(raw)
					if err != nil || ctxID != 0 {
						continue
					}
					reply := AppendDatagramPayload(nil, 0, append([]byte("dgram:"), data...))
					if err := str.SendDatagram(reply); err != nil {
						return
					}
				}
			} else {
				for {
					typ, payload, err := ReadCapsule(str)
					if err != nil {
						return
					}
					if typ != CapsuleTypeDatagram {
						continue
					}
					ctxID, data, err := ParseDatagramPayload(payload)
					if err != nil || ctxID != 0 {
						continue
					}
					reply := AppendDatagramPayload(nil, 0, append([]byte("capsule:"), data...))
					if err := WriteCapsule(str, CapsuleTypeDatagram, reply); err != nil {
						return
					}
				}
			}

		case "connect-ip":
			if !strings.HasPrefix(r.URL.Path, "/.well-known/masque/ip/") {
				http.Error(w, "bad path", http.StatusBadRequest)
				return
			}
			w.Header().Set("Capsule-Protocol", "?1")
			w.WriteHeader(http.StatusOK)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			str := w.(http3.HTTPStreamer).HTTPStream()
			defer str.Close()

			// Send an ADDRESS_ASSIGN (0x01) capsule.
			assignPayload := EncodeAddressAssign([]AssignedAddress{
				{RequestID: 0, Prefix: netip.MustParsePrefix("10.99.0.2/24")},
			})
			if err := WriteCapsule(str, CapsuleTypeAddressAssign, assignPayload); err != nil {
				return
			}

			// Echo IP packets via DATAGRAM capsule (0x00), or also accept QUIC datagrams if enabled.
			if enableDatagrams {
				go func() {
					for {
						raw, err := str.ReceiveDatagram(r.Context())
						if err != nil {
							return
						}
						ctxID, data, err := ParseDatagramPayload(raw)
						if err != nil || ctxID != 0 {
							continue
						}
						_ = WriteCapsule(str, CapsuleTypeDatagram, AppendDatagramPayload(nil, 0, data))
					}
				}()
			}

			for {
				typ, payload, err := ReadCapsule(str)
				if err != nil {
					return
				}
				if typ != CapsuleTypeDatagram {
					continue
				}
				ctxID, data, err := ParseDatagramPayload(payload)
				if err != nil || ctxID != 0 {
					continue
				}
				if err := WriteCapsule(str, CapsuleTypeDatagram, AppendDatagramPayload(nil, 0, data)); err != nil {
					return
				}
			}

		default:
			http.Error(w, "unsupported protocol", http.StatusNotImplemented)
		}
	})

	srv := &http3.Server{
		TLSConfig:       tlsCfg,
		QUICConfig:      quicCfg,
		EnableDatagrams: enableDatagrams,
		Handler:         handler,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			ms.connHits.Add(1)
			ms.connsMu.Lock()
			ms.conns = append(ms.conns, c)
			ms.connsMu.Unlock()
			return ctx
		},
	}
	ms.server = srv

	go func() {
		_ = srv.ServeListener(ln)
	}()

	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		_ = udpConn.Close()
	})
	return ms
}

func (m *mockMasqueServer) closeAllClientConns() {
	m.connsMu.Lock()
	conns := append([]*quic.Conn(nil), m.conns...)
	m.conns = nil
	m.connsMu.Unlock()
	for _, c := range conns {
		_ = c.CloseWithError(0, "server restart")
	}
}

func generateTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
		NextProtos: []string{"h3"},
	}
}

func TestRegisterAndBuild(t *testing.T) {
	reg := transport.NewRegistry()
	Register(reg)

	d, err := reg.Build(transport.Spec{
		Type:               "masque",
		Addr:               "127.0.0.1:443",
		Bearer:             "secret",
		ServerName:         "proxy.example",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("Build masque: %v", err)
	}
	md, ok := d.(*Dialer)
	if !ok {
		t.Fatalf("expected *Dialer, got %T", d)
	}
	if _, ok := d.(transport.PacketDialer); !ok {
		t.Fatal("Dialer must implement transport.PacketDialer")
	}
	if err := md.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestHTTP3ConnectTCP(t *testing.T) {
	srv := startMockMasqueServer(t, true, "tok-123")
	d, err := NewDialer(transport.Spec{
		Addr:               srv.addr,
		Bearer:             "tok-123",
		ServerName:         "localhost",
		InsecureSkipVerify: true,
		Headers:            map[string]string{"X-Test": "1"},
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	defer func() { _ = d.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn, err := d.DialContext(ctx, "tcp", "example.com:443")
			if err != nil {
				t.Errorf("DialContext(%d): %v", id, err)
				return
			}
			defer conn.Close()

			msg := []byte("hello-h3-connect")
			if _, err := conn.Write(msg); err != nil {
				t.Errorf("Write(%d): %v", id, err)
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Errorf("ReadFull(%d): %v", id, err)
				return
			}
			if !bytes.Equal(buf, msg) {
				t.Errorf("got %q, want %q", buf, msg)
			}
		}(i)
	}
	wg.Wait()

	// All 4 concurrent streams should reuse the same single QUIC connection.
	if hits := srv.connHits.Load(); hits != 1 {
		t.Fatalf("expected 1 multiplexed QUIC connection, got %d", hits)
	}
}

func TestConnectUDPDatagram(t *testing.T) {
	srv := startMockMasqueServer(t, true, "udp-tok")
	d, err := NewDialer(transport.Spec{
		Addr:               srv.addr,
		Bearer:             "udp-tok",
		ServerName:         "localhost",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	defer func() { _ = d.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Test PacketDialer (DialPacket)
	pc, err := d.DialPacket(ctx, "198.51.100.10:5353")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer pc.Close()

	if _, err := pc.WriteTo([]byte("ping-1"), pc.(*udpPacketConn).RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 256)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, addr, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if addr == nil || addr.String() != "198.51.100.10:5353" {
		t.Fatalf("unexpected remote addr: %v", addr)
	}
	if got := string(buf[:n]); got != "dgram:ping-1" {
		t.Fatalf("got %q, want %q", got, "dgram:ping-1")
	}

	// Test connected UDP via DialContext("udp", ...)
	uc, err := d.DialContext(ctx, "udp", "198.51.100.11:443")
	if err != nil {
		t.Fatalf("DialContext udp: %v", err)
	}
	defer uc.Close()

	if _, err := uc.Write([]byte("ping-2")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = uc.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got := string(buf[:n]); got != "dgram:ping-2" {
		t.Fatalf("got %q, want %q", got, "dgram:ping-2")
	}
}

func TestConnectUDPCapsuleFallback(t *testing.T) {
	srv := startMockMasqueServer(t, false, "")
	d, err := NewDialer(transport.Spec{
		Addr:               srv.addr,
		ServerName:         "localhost",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	defer func() { _ = d.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pc, err := d.DialPacket(ctx, "203.0.113.5:53")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer pc.Close()

	if _, err := pc.WriteTo([]byte("fallback"), nil); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 256)
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if got := string(buf[:n]); got != "capsule:fallback" {
		t.Fatalf("got %q, want %q", got, "capsule:fallback")
	}
}

func TestConnectIP(t *testing.T) {
	srv := startMockMasqueServer(t, false, "ip-tok")
	d, err := NewDialer(transport.Spec{
		Addr:               srv.addr,
		Bearer:             "ip-tok",
		ServerName:         "localhost",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	defer func() { _ = d.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ipConn, err := d.DialIPTunnel(ctx, "*")
	if err != nil {
		t.Fatalf("DialIPTunnel: %v", err)
	}
	defer ipConn.Close()

	// Exchange a dummy IPv4 packet over DATAGRAM capsule (0x00).
	pkt := []byte{0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 10, 99, 0, 2, 1, 1, 1, 1, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	if _, err := ipConn.WritePacket(pkt); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}

	buf := make([]byte, 2048)
	_ = ipConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := ipConn.ReadPacket(buf)
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("echoed IP packet mismatch: got %x, want %x", buf[:n], pkt)
	}

	// ADDRESS_ASSIGN capsule was sent by server before the echoed packet.
	assigned := ipConn.AssignedAddresses()
	if len(assigned) != 1 || assigned[0] != netip.MustParsePrefix("10.99.0.2/24") {
		t.Fatalf("unexpected assigned addresses: %v", assigned)
	}
}

func TestSessionReconnectAndClose(t *testing.T) {
	srv := startMockMasqueServer(t, true, "")
	d, err := NewDialer(transport.Spec{
		Addr:               srv.addr,
		ServerName:         "localhost",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1, err := d.DialContext(ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("first DialContext: %v", err)
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if other, err := d.DialContext(stopped, "tcp", "example.com:81"); err == nil {
		other.Close()
		t.Fatal("canceled stream opened")
	}
	c1.SetDeadline(time.Now().Add(time.Second))
	if _, err = c1.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(c1, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	_ = c1.Close()

	// Simulate broken/idle-closed QUIC session on the server side.
	srv.closeAllClientConns()
	time.Sleep(50 * time.Millisecond)

	c2, err := d.DialContext(ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("reconnect DialContext: %v", err)
	}
	if _, err := c2.Write([]byte("after-reconnect")); err != nil {
		t.Fatalf("Write after reconnect: %v", err)
	}
	buf := make([]byte, 15)
	if _, err := io.ReadFull(c2, buf); err != nil {
		t.Fatalf("ReadFull after reconnect: %v", err)
	}
	_ = c2.Close()

	if hits := srv.connHits.Load(); hits < 2 {
		t.Fatalf("expected reconnect to establish a new QUIC connection, hits=%d", hits)
	}

	// Idempotent Close under concurrency.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := d.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
	}
	wg.Wait()

	if _, err := d.DialContext(ctx, "tcp", "example.com:80"); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got %v", err)
	}
}
