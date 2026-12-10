package ss2022

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/ssrf"
)

type mockSSInboundBackend struct {
	mu          sync.Mutex
	dialRecords []struct {
		subj    pipeline.Subject
		network string
		addr    string
	}
	packetSubjs []pipeline.Subject

	onDialTarget func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	onDialPacket func(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}

func (b *mockSSInboundBackend) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func (b *mockSSInboundBackend) DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
	b.mu.Lock()
	b.dialRecords = append(b.dialRecords, struct {
		subj    pipeline.Subject
		network string
		addr    string
	}{subj: subj, network: network, addr: addr})
	b.mu.Unlock()

	if b.onDialTarget != nil {
		return b.onDialTarget(ctx, subj, network, addr)
	}
	return net.DialTimeout(network, addr, 3*time.Second)
}

func (b *mockSSInboundBackend) DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error) {
	b.mu.Lock()
	b.packetSubjs = append(b.packetSubjs, subj)
	b.mu.Unlock()

	if b.onDialPacket != nil {
		return b.onDialPacket(ctx, subj)
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

func startSS2022InboundServer(t *testing.T, srv *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Serve did not exit on Shutdown")
		}
	})
	return ln.Addr().String()
}

func startSSEchoTCPTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo tcp listen: %v", err)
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

func startSSEchoUDPTarget(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo udp listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var hits atomic.Int32
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), &hits
}

func makeRandomPSKBase64(t *testing.T, size int) string {
	t.Helper()
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestSS2022ServerTCPRoundTripAllCiphers(t *testing.T) {
	reg := inbound.NewRegistry()
	RegisterInbound(reg)
	for _, name := range []string{"ss2022", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"} {
		if !reg.Has(name) {
			t.Fatalf("expected %q to be registered", name)
		}
	}

	cases := []struct {
		specType string
		method   string
		keySize  int
	}{
		{specType: "ss2022", method: "2022-blake3-aes-128-gcm", keySize: 16},
		{specType: "2022-blake3-aes-256-gcm", method: "", keySize: 32},
		{specType: "ss2022", method: "2022-blake3-chacha20-poly1305", keySize: 32},
	}

	echoAddr := startSSEchoTCPTarget(t)

	for _, tc := range cases {
		t.Run(tc.specType+"/"+tc.method, func(t *testing.T) {
			pskB64 := makeRandomPSKBase64(t, tc.keySize)
			backend := &mockSSInboundBackend{}

			ls, err := reg.Build(inbound.Spec{
				Type:         tc.specType,
				Method:       tc.method,
				PreSharedKey: pskB64,
				Backend:      backend,
				Users: []inbound.UserSpec{
					{ID: "bob", Tags: map[string]string{"tier": "gold"}},
				},
			})
			if err != nil {
				t.Fatalf("Registry.Build: %v", err)
			}
			srv := ls.(*Server)
			srvAddr := startSS2022InboundServer(t, srv)

			clientMethod := tc.method
			if clientMethod == "" {
				clientMethod = tc.specType
			}
			client, err := New(Config{
				Addr:         srvAddr,
				Method:       clientMethod,
				PreSharedKey: pskB64,
			})
			if err != nil {
				t.Fatalf("ss2022.New: %v", err)
			}

			conn, err := client.DialContext(context.Background(), "tcp", echoAddr)
			if err != nil {
				t.Fatalf("DialContext TCP: %v", err)
			}
			defer conn.Close()

			payload := bytes.Repeat([]byte("ss2022-inbound-tcp-"), 128)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("TCP echo mismatch")
			}

			backend.mu.Lock()
			if len(backend.dialRecords) != 1 {
				backend.mu.Unlock()
				t.Fatalf("expected 1 dial record, got %d", len(backend.dialRecords))
			}
			rec := backend.dialRecords[0]
			backend.mu.Unlock()
			if rec.subj.ID != "bob" || rec.subj.AuthMethod != "ss2022" || rec.subj.Tags["tier"] != "gold" {
				t.Fatalf("unexpected subject: %+v", rec.subj)
			}
		})
	}
}

func TestSS2022ServerTCPInitialPayload(t *testing.T) {
	pskB64 := makeRandomPSKBase64(t, 16)
	psk, _ := decodeBase64Flexible(pskB64)
	echoAddr := startSSEchoTCPTarget(t)
	backend := &mockSSInboundBackend{}

	srv, err := NewServer(ServerConfig{
		Method:       "2022-blake3-aes-128-gcm",
		PreSharedKey: pskB64,
		Backend:      backend,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srvAddr := startSS2022InboundServer(t, srv)

	raw, err := net.DialTimeout("tcp", srvAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer raw.Close()

	targetHdr, err := encodeAddr(echoAddr)
	if err != nil {
		t.Fatalf("encodeAddr: %v", err)
	}
	sc := &clientStreamConn{
		Conn:      raw,
		spec:      supportedCiphers["2022-blake3-aes-128-gcm"],
		psk:       psk,
		targetHdr: targetHdr,
		replay:    newSaltFilter(maxSalts),
		nowFunc:   time.Now,
	}
	initMsg := []byte("early-initial-payload-data")
	if err := sc.sendRequestHeader(initMsg); err != nil {
		t.Fatalf("sendRequestHeader: %v", err)
	}
	got := make([]byte, len(initMsg))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, initMsg) {
		t.Fatalf("initial payload echo mismatch: got %q want %q", got, initMsg)
	}
}

func TestSS2022ServerUDPRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		method  string
		keySize int
	}{
		{"2022-blake3-aes-128-gcm", 16},
		{"2022-blake3-aes-256-gcm", 32},
		{"2022-blake3-chacha20-poly1305", 32},
	} {
		t.Run(tc.method, func(t *testing.T) {
			pskB64 := makeRandomPSKBase64(t, tc.keySize)
			udpEchoAddr, _ := startSSEchoUDPTarget(t)
			backend := &mockSSInboundBackend{}

			srv, err := NewServer(ServerConfig{
				Method:       tc.method,
				PreSharedKey: pskB64,
				Backend:      backend,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			srvAddr := startSS2022InboundServer(t, srv)
			deadline := time.Now().Add(2 * time.Second)
			for srv.UDPAddr() == nil && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if srv.UDPAddr() == nil {
				t.Fatal("expected Serve to auto-bind UDPAddr")
			}

			client, err := New(Config{
				Addr:         srvAddr,
				Method:       tc.method,
				PreSharedKey: pskB64,
			})
			if err != nil {
				t.Fatalf("ss2022.New: %v", err)
			}

			pc, err := client.DialPacket(context.Background(), "")
			if err != nil {
				t.Fatalf("DialPacket: %v", err)
			}
			defer pc.Close()

			dst, err := net.ResolveUDPAddr("udp", udpEchoAddr)
			if err != nil {
				t.Fatalf("ResolveUDPAddr: %v", err)
			}
			msg := []byte("ss2022-udp-roundtrip-" + tc.method)
			if _, err := pc.WriteTo(msg, dst); err != nil {
				t.Fatalf("WriteTo: %v", err)
			}

			buf := make([]byte, 1024)
			_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("ReadFrom: %v", err)
			}
			if !bytes.Equal(buf[:n], msg) {
				t.Fatalf("UDP echo mismatch: got %q want %q", buf[:n], msg)
			}
			if src.String() != udpEchoAddr {
				t.Fatalf("unexpected UDP src: got %q want %q", src.String(), udpEchoAddr)
			}
		})
	}
}

func TestSS2022ServerAntiReplayTCPAndUDP(t *testing.T) {
	pskB64 := makeRandomPSKBase64(t, 16)
	psk, _ := decodeBase64Flexible(pskB64)
	cspec := supportedCiphers["2022-blake3-aes-128-gcm"]

	tcpEchoAddr := startSSEchoTCPTarget(t)
	udpEchoAddr, udpHits := startSSEchoUDPTarget(t)

	var tcpDialCount atomic.Int32
	backend := &mockSSInboundBackend{
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			tcpDialCount.Add(1)
			return net.DialTimeout(network, addr, 2*time.Second)
		},
	}

	srv, err := NewServer(ServerConfig{
		Method:       "2022-blake3-aes-128-gcm",
		PreSharedKey: pskB64,
		Backend:      backend,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srvAddr := startSS2022InboundServer(t, srv)

	// 1. TCP Salt Anti-Replay: build one valid handshake wire blob and replay it.
	targetHdr, err := encodeAddr(tcpEchoAddr)
	if err != nil {
		t.Fatalf("encodeAddr: %v", err)
	}
	salt := make([]byte, cspec.saltSize)
	_, _ = rand.Read(salt)
	aead, err := deriveSessionAEAD(cspec, psk, salt)
	if err != nil {
		t.Fatalf("deriveSessionAEAD: %v", err)
	}

	var varBuf bytes.Buffer
	varBuf.Write(targetHdr)
	varBuf.Write([]byte{0, 0})
	varBuf.WriteString("hello")
	varPlain := varBuf.Bytes()

	var fixedPlain [tcpHeaderFixedSize]byte
	fixedPlain[0] = streamTypeClient
	binary.BigEndian.PutUint64(fixedPlain[1:9], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(fixedPlain[9:11], uint16(len(varPlain)))

	var wNonce [nonceSize]byte
	var handshake bytes.Buffer
	handshake.Write(salt)
	handshake.Write(aead.Seal(nil, wNonce[:], fixedPlain[:], nil))
	incrementNonce(&wNonce)
	handshake.Write(aead.Seal(nil, wNonce[:], varPlain, nil))

	// First attempt succeeds.
	c1, err := net.DialTimeout("tcp", srvAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	if _, err := c1.Write(handshake.Bytes()); err != nil {
		t.Fatalf("write c1: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	one := make([]byte, 1)
	if _, err := c1.Read(one); err != nil {
		_ = c1.Close()
		t.Fatalf("expected response on first handshake, got %v", err)
	}
	_ = c1.Close()

	// Replay exact same handshake with duplicate salt -> must be rejected!
	c2, err := net.DialTimeout("tcp", srvAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	if _, err := c2.Write(handshake.Bytes()); err != nil {
		t.Fatalf("write c2: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, rerr := c2.Read(one); rerr == nil {
		_ = c2.Close()
		t.Fatal("expected replayed TCP salt connection to be rejected/closed")
	}
	_ = c2.Close()

	if tcpDialCount.Load() != 1 {
		t.Fatalf("expected DialTarget called once (replay rejected), got %d", tcpDialCount.Load())
	}

	// 2. UDP PacketID Anti-Replay: seal one UDP packet and send it twice.
	srvUDPAddr, err := net.ResolveUDPAddr("udp", srvAddr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	rawUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer rawUDP.Close()

	udpDstHdr, err := encodeAddr(udpEchoAddr)
	if err != nil {
		t.Fatalf("encodeAddr udp: %v", err)
	}
	var udpBody bytes.Buffer
	udpBody.WriteByte(streamTypeClient)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(time.Now().Unix()))
	udpBody.Write(tsBuf[:])
	udpBody.Write([]byte{0, 0})
	udpBody.Write(udpDstHdr)
	udpBody.WriteString("udp-once")

	sealedPkt, err := sealUDPPacket(cspec, psk, 0x1122334455667788, 0, udpBody.Bytes())
	if err != nil {
		t.Fatalf("sealUDPPacket: %v", err)
	}

	// Send first time.
	if _, err := rawUDP.WriteTo(sealedPkt, srvUDPAddr); err != nil {
		t.Fatalf("WriteTo 1: %v", err)
	}
	respBuf := make([]byte, 1024)
	_ = rawUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := rawUDP.ReadFrom(respBuf); err != nil {
		t.Fatalf("expected reply for original UDP packet: %v", err)
	}

	// Replay exact same UDP packet -> must be dropped!
	if _, err := rawUDP.WriteTo(sealedPkt, srvUDPAddr); err != nil {
		t.Fatalf("WriteTo 2: %v", err)
	}
	_ = rawUDP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, _, err := rawUDP.ReadFrom(respBuf); err == nil {
		t.Fatal("expected replayed UDP packet to be dropped")
	}

	// Also test stale timestamp outside maxTimestampDrift -> must be dropped!
	var staleBody bytes.Buffer
	staleBody.WriteByte(streamTypeClient)
	binary.BigEndian.PutUint64(tsBuf[:], uint64(time.Now().Add(-2*time.Minute).Unix()))
	staleBody.Write(tsBuf[:])
	staleBody.Write([]byte{0, 0})
	staleBody.Write(udpDstHdr)
	staleBody.WriteString("udp-stale")
	stalePkt, err := sealUDPPacket(cspec, psk, 0x1122334455667788, 1, staleBody.Bytes())
	if err != nil {
		t.Fatalf("sealUDPPacket stale: %v", err)
	}
	if _, err := rawUDP.WriteTo(stalePkt, srvUDPAddr); err != nil {
		t.Fatalf("WriteTo stale: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	if udpHits.Load() != 1 {
		t.Fatalf("expected UDP echo target to receive exactly 1 packet, got %d", udpHits.Load())
	}
}

func TestSS2022ServerSSRFBlock(t *testing.T) {
	pskB64 := makeRandomPSKBase64(t, 16)
	guard, err := ssrf.NewGuard(ssrf.Policy{
		DenyPrivateNetworks: true,
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	var dialTargetCalls atomic.Int32
	var udpWriteCalls atomic.Int32
	backend := &mockSSInboundBackend{
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			dialTargetCalls.Add(1)
			return nil, errors.New("should be blocked by ssrf guard")
		},
		onDialPacket: func(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			return &countingSSPacketConn{PacketConn: pc, writes: &udpWriteCalls}, nil
		},
	}

	srv, err := NewServer(ServerConfig{
		Method:       "2022-blake3-aes-128-gcm",
		PreSharedKey: pskB64,
		Backend:      backend,
		Guard:        guard,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srvAddr := startSS2022InboundServer(t, srv)

	client, err := New(Config{
		Addr:         srvAddr,
		Method:       "2022-blake3-aes-128-gcm",
		PreSharedKey: pskB64,
	})
	if err != nil {
		t.Fatalf("ss2022.New: %v", err)
	}

	// TCP SSRF targets: 127.0.0.1 and 169.254.169.254
	for _, target := range []string{"127.0.0.1:80", "169.254.169.254:80"} {
		c, err := client.DialContext(context.Background(), "tcp", target)
		if err == nil {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			var buf [16]byte
			_, rerr := c.Read(buf[:])
			_ = c.Close()
			if rerr == nil {
				t.Fatalf("expected SSRF block (EOF/error) for TCP target %s", target)
			}
		}
	}
	if dialTargetCalls.Load() != 0 {
		t.Fatalf("expected 0 DialTarget calls for SSRF-blocked TCP targets, got %d", dialTargetCalls.Load())
	}

	// UDP SSRF targets: 127.0.0.1 and 169.254.169.254
	pc, err := client.DialPacket(context.Background(), "")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer pc.Close()
	for _, ipStr := range []string{"127.0.0.1", "169.254.169.254"} {
		dst := &net.UDPAddr{IP: net.ParseIP(ipStr), Port: 53}
		if _, err := pc.WriteTo([]byte("blocked-udp"), dst); err != nil {
			t.Fatalf("WriteTo %s: %v", ipStr, err)
		}
	}
	time.Sleep(150 * time.Millisecond)
	if udpWriteCalls.Load() != 0 {
		t.Fatalf("expected 0 outbound UDP WriteTo calls for SSRF-blocked destinations, got %d", udpWriteCalls.Load())
	}
}

type countingSSPacketConn struct {
	net.PacketConn
	writes *atomic.Int32
}

func (c *countingSSPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writes.Add(1)
	return c.PacketConn.WriteTo(p, addr)
}
