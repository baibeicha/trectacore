package shadowsocks

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
)

type mockSSServer struct {
	tcpLn  net.Listener
	udpPC  net.PacketConn
	spec   cipherSpec
	master []byte
	replay *saltFilter
	wg     sync.WaitGroup
}

func newMockSSServer(t *testing.T, method, password string) *mockSSServer {
	t.Helper()
	cspec := supportedCiphers[method]
	master := evpBytesToKey([]byte(password), cspec.keySize)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	udpPC, err := net.ListenPacket("udp", tcpLn.Addr().String())
	if err != nil {
		_ = tcpLn.Close()
		t.Fatalf("udp listen: %v", err)
	}

	s := &mockSSServer{
		tcpLn:  tcpLn,
		udpPC:  udpPC,
		spec:   cspec,
		master: master,
		replay: newSaltFilter(maxSalts),
	}

	s.wg.Add(2)
	go s.serveTCP()
	go s.serveUDP()
	t.Cleanup(s.Close)
	return s
}

func (s *mockSSServer) Addr() string {
	return s.tcpLn.Addr().String()
}

func (s *mockSSServer) Close() {
	_ = s.tcpLn.Close()
	_ = s.udpPC.Close()
	s.wg.Wait()
}

func (s *mockSSServer) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			return
		}
		go s.handleTCP(conn)
	}
}

func (s *mockSSServer) handleTCP(raw net.Conn) {
	defer raw.Close()
	sc := newStreamConn(raw, s.spec, s.master, s.replay)

	// Read target address header + initial payload, then echo back everything.
	buf := make([]byte, 32*1024)
	n, err := sc.Read(buf)
	if err != nil {
		return
	}
	_, payload, err := decodeAddr(buf[:n])
	if err != nil {
		return
	}
	if len(payload) > 0 {
		if _, err := sc.Write(payload); err != nil {
			return
		}
	}
	_, _ = io.Copy(sc, sc)
}

func (s *mockSSServer) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := s.udpPC.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		if len(pkt) < s.spec.saltSize {
			continue
		}
		salt := pkt[:s.spec.saltSize]
		if !s.replay.Add(salt) {
			continue
		}
		aead, err := deriveSubkeyAEAD(s.spec, s.master, salt)
		if err != nil {
			continue
		}
		plain, err := aead.Open(nil, zeroNonce, pkt[s.spec.saltSize:], nil)
		if err != nil {
			continue
		}
		dstAddr, payload, err := decodeAddr(plain)
		if err != nil {
			continue
		}
		// Echo back with dstAddr as source ATYP header.
		hdr, err := encodeAddr(dstAddr.String())
		if err != nil {
			continue
		}
		respPlain := append(hdr, payload...)
		respSalt := make([]byte, s.spec.saltSize)
		_, _ = rand.Read(respSalt)
		respAEAD, err := deriveSubkeyAEAD(s.spec, s.master, respSalt)
		if err != nil {
			continue
		}
		respPkt := append(respSalt, respAEAD.Seal(nil, zeroNonce, respPlain, nil)...)
		_, _ = s.udpPC.WriteTo(respPkt, clientAddr)
	}
}

func TestShadowsocksTCPAndUDPAllCiphers(t *testing.T) {
	ciphers := []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}
	reg := transport.NewRegistry()
	Register(reg)

	for _, method := range ciphers {
		t.Run(method, func(t *testing.T) {
			srv := newMockSSServer(t, method, "hunter2-secret")

			d, err := reg.Build(transport.Spec{
				Type:     "ss",
				Addr:     srv.Addr(),
				Method:   method,
				Password: "hunter2-secret",
				Timeout:  5 * time.Second,
			})
			if err != nil {
				t.Fatalf("Build: %v", err)
			}

			// TCP test with multi-chunk payload (> 16383 bytes).
			conn, err := d.DialContext(context.Background(), "tcp", "example.com:443")
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			payload := make([]byte, 24*1024)
			_, _ = rand.Read(payload)

			errCh := make(chan error, 1)
			go func() {
				_, werr := conn.Write(payload)
				errCh <- werr
			}()

			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if werr := <-errCh; werr != nil {
				t.Fatalf("Write: %v", werr)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("TCP echo payload mismatch")
			}
			_ = conn.Close()

			// UDP PacketDialer test.
			pd, ok := d.(transport.PacketDialer)
			if !ok {
				t.Fatalf("Dialer does not implement transport.PacketDialer")
			}
			pc, err := pd.DialPacket(context.Background(), "8.8.8.8:53")
			if err != nil {
				t.Fatalf("DialPacket: %v", err)
			}
			defer pc.Close()

			target := &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}
			msg := []byte("dns-query-payload")
			if _, err := pc.WriteTo(msg, target); err != nil {
				t.Fatalf("WriteTo: %v", err)
			}
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			rbuf := make([]byte, 1024)
			n, src, err := pc.ReadFrom(rbuf)
			if err != nil {
				t.Fatalf("ReadFrom: %v", err)
			}
			if !bytes.Equal(rbuf[:n], msg) {
				t.Fatalf("UDP echo mismatch: got %q, want %q", rbuf[:n], msg)
			}
			if src.String() != "8.8.8.8:53" {
				t.Fatalf("UDP src addr mismatch: got %q", src.String())
			}
		})
	}
}

func TestShadowsocksBaseDialerDialOnConnAndReplay(t *testing.T) {
	srv := newMockSSServer(t, "aes-256-gcm", "pass")

	var baseCalled atomic.Int32
	base := dialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		baseCalled.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})

	d, err := New(Config{
		Addr:       srv.Addr(),
		Method:     "aes-256-gcm",
		Password:   "pass",
		BaseDialer: base,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	c, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_, _ = c.Write([]byte("abc"))
	buf := make([]byte, 3)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "abc" {
		t.Fatalf("echo failed: %q, %v", buf, err)
	}
	_ = c.Close()

	if baseCalled.Load() != 1 {
		t.Fatalf("expected BaseDialer called once, got %d", baseCalled.Load())
	}

	// DialOnConn
	raw, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	oc, err := d.DialOnConn(context.Background(), raw, "tcp", "[::1]:9000")
	if err != nil {
		t.Fatalf("DialOnConn: %v", err)
	}
	_, _ = oc.Write([]byte("xyz"))
	buf2 := make([]byte, 3)
	if _, err := io.ReadFull(oc, buf2); err != nil || string(buf2) != "xyz" {
		t.Fatalf("DialOnConn echo failed: %q, %v", buf2, err)
	}
	_ = oc.Close()

	// Replay filter unit check (lazy allocation + ring eviction)
	sf := newSaltFilter(3)
	if sf.seen != nil || sf.ring != nil {
		t.Fatal("expected lazy saltFilter initialization without pre-allocation")
	}
	s1 := []byte("0123456789abcde1")
	s2 := []byte("0123456789abcde2")
	s3 := []byte("0123456789abcde3")
	s4 := []byte("0123456789abcde4")
	if !sf.Add(s1) || sf.Add(s1) || !sf.Add(s2) || !sf.Add(s3) {
		t.Fatal("unexpected saltFilter add/duplicate behavior")
	}
	if sf.Add(s1) {
		t.Fatal("s1 must still be rejected before eviction")
	}
	if !sf.Add(s4) {
		t.Fatal("s4 must succeed and evict s1")
	}
	if !sf.Add(s1) {
		t.Fatal("evicted s1 should be accepted once displaced by s4")
	}
}

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}
