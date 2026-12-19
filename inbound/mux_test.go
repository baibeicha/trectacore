package inbound

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/pipeline"
)

type dialRecord struct {
	subj    pipeline.Subject
	network string
	addr    string
}

type mockBackend struct {
	mu          sync.Mutex
	httpReqs    []string
	dials       []dialRecord
	packetSubjs []pipeline.Subject

	onHTTP       func(w http.ResponseWriter, r *http.Request)
	onDialTarget func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	onDialPacket func(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}

func (b *mockBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	b.httpReqs = append(b.httpReqs, r.Method+" "+r.RequestURI)
	b.mu.Unlock()

	if b.onHTTP != nil {
		b.onHTTP(w, r)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok")
}

func (b *mockBackend) DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
	b.mu.Lock()
	b.dials = append(b.dials, dialRecord{subj: subj, network: network, addr: addr})
	b.mu.Unlock()

	if b.onDialTarget != nil {
		return b.onDialTarget(ctx, subj, network, addr)
	}
	return nil, errors.New("dial target not configured")
}

func (b *mockBackend) DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error) {
	b.mu.Lock()
	b.packetSubjs = append(b.packetSubjs, subj)
	b.mu.Unlock()

	if b.onDialPacket != nil {
		return b.onDialPacket(ctx, subj)
	}
	return nil, errors.New("dial packet not configured")
}

func startTestMixed(t *testing.T, b Backend) (*Mixed, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	m := NewMixed(b)
	errCh := make(chan error, 1)
	go func() {
		errCh <- m.Serve(ln)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = m.Shutdown(ctx)
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("Mixed.Serve returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Mixed.Serve did not exit on Shutdown")
		}
	})
	return m, ln.Addr().String()
}

func startEchoTCPServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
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

func TestPeekConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		_, _ = c2.Write([]byte("hello world"))
		_ = c2.Close()
	}()

	pc := NewPeekConn(c1)
	peeked, err := pc.Peek(5)
	if err != nil {
		t.Fatalf("Peek: %v", err)
	}
	if string(peeked) != "hello" {
		t.Fatalf("Peek = %q, want %q", peeked, "hello")
	}

	got, err := io.ReadAll(pc)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "hello world" {
		t.Fatalf("ReadAll = %q, want %q", got, "hello world")
	}
}

func TestMixedHTTP(t *testing.T) {
	b := &mockBackend{
		onHTTP: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Proto", r.Proto)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "hello-http")
		},
	}
	_, addr := startTestMixed(t, b)

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
		Timeout: 3 * time.Second,
	}
	resp, err := client.Get("http://example.com/test")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "hello-http" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, body)
	}
}

func TestMixedHTTPConnect(t *testing.T) {
	echoAddr := startEchoTCPServer(t)

	b := &mockBackend{
		onHTTP: func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "expected CONNECT", http.StatusBadRequest)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			target, err := net.Dial("tcp", echoAddr)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			clientConn, bufRW, err := hj.Hijack()
			if err != nil {
				_ = target.Close()
				return
			}
			_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			if bufRW.Reader.Buffered() > 0 {
				buffered := make([]byte, bufRW.Reader.Buffered())
				_, _ = bufRW.Read(buffered)
				_, _ = target.Write(buffered)
			}
			go func() {
				_ = relayConn(context.Background(), clientConn, target)
			}()
		},
	}
	_, addr := startTestMixed(t, b)

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	_, err = io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	if err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}

	msg := []byte("ping-connect")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write tunnel: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read tunnel: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("tunnel echo = %q, want %q", got, msg)
	}
}

func TestMixedH2C(t *testing.T) {
	b := &mockBackend{
		onHTTP: func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 {
				http.Error(w, "expected HTTP/2", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "hello-h2c")
		},
	}
	_, addr := startTestMixed(t, b)

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	client := &http.Client{
		Transport: &http.Transport{
			Protocols: &protos,
		},
		Timeout: 3 * time.Second,
	}

	resp, err := client.Get("http://" + addr + "/h2c")
	if err != nil {
		t.Fatalf("H2C GET: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK || string(body) != "hello-h2c" {
		t.Fatalf("unexpected H2C response: proto=%s status=%d body=%q", resp.Proto, resp.StatusCode, body)
	}
}

func TestMixedSOCKS4And4a(t *testing.T) {
	echoAddr := startEchoTCPServer(t)

	b := &mockBackend{
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			return net.Dial(network, echoAddr)
		},
	}
	_, addr := startTestMixed(t, b)

	t.Run("SOCKS4_IPv4", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		var req bytes.Buffer
		req.WriteByte(0x04) // VN
		req.WriteByte(0x01) // CONNECT
		_ = binary.Write(&req, binary.BigEndian, uint16(80))
		req.Write([]byte{93, 184, 216, 34})
		req.WriteString("billing-service")
		req.WriteByte(0x00)

		if _, err := conn.Write(req.Bytes()); err != nil {
			t.Fatalf("write req: %v", err)
		}

		var rep [8]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatalf("read rep: %v", err)
		}
		if rep[0] != 0x00 || rep[1] != 0x5A {
			t.Fatalf("unexpected SOCKS4 reply: %x", rep)
		}

		msg := []byte("socks4-echo")
		_, _ = conn.Write(msg)
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read echo: %v", err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("echo = %q, want %q", got, msg)
		}
	})

	t.Run("SOCKS4a_Domain", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()

		var req bytes.Buffer
		req.WriteByte(0x04) // VN
		req.WriteByte(0x01) // CONNECT
		_ = binary.Write(&req, binary.BigEndian, uint16(443))
		req.Write([]byte{0, 0, 0, 1}) // 0.0.0.1 -> SOCKS4a
		req.WriteString("profile~work.pool~de")
		req.WriteByte(0x00)
		req.WriteString("example.org")
		req.WriteByte(0x00)

		if _, err := conn.Write(req.Bytes()); err != nil {
			t.Fatalf("write req: %v", err)
		}

		var rep [8]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatalf("read rep: %v", err)
		}
		if rep[0] != 0x00 || rep[1] != 0x5A {
			t.Fatalf("unexpected SOCKS4a reply: %x", rep)
		}

		b.mu.Lock()
		last := b.dials[len(b.dials)-1]
		b.mu.Unlock()
		if last.addr != "example.org:443" {
			t.Fatalf("dialed addr = %q, want %q", last.addr, "example.org:443")
		}
		if last.subj.Profile != "work" || last.subj.Pool != "de" {
			t.Fatalf("unexpected subject: %+v", last.subj)
		}
	})
}

func TestMixedSOCKS5NoAuth(t *testing.T) {
	echoAddr := startEchoTCPServer(t)

	b := &mockBackend{
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			return net.Dial(network, echoAddr)
		},
	}
	_, addr := startTestMixed(t, b)

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// Greeting: VER=5, NMETHODS=1, METHOD=0x00 (NO AUTH)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	var methodSel [2]byte
	if _, err := io.ReadFull(conn, methodSel[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}
	if methodSel != [2]byte{0x05, 0x00} {
		t.Fatalf("method selection = %x, want 0500", methodSel)
	}

	// CONNECT IPv4 127.0.0.1:8080
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90}
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("CONNECT failed: %x", rep)
	}

	msg := []byte("socks5-noauth")
	_, _ = conn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

func TestMixedSOCKS5UserPassRouting(t *testing.T) {
	echoAddr := startEchoTCPServer(t)

	b := &mockBackend{
		onDialTarget: func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
			return net.Dial(network, echoAddr)
		},
	}
	_, addr := startTestMixed(t, b)

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// Offer NO AUTH (0x00) and USER/PASS (0x02); server should pick 0x02.
	if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	var methodSel [2]byte
	if _, err := io.ReadFull(conn, methodSel[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}
	if methodSel != [2]byte{0x05, 0x02} {
		t.Fatalf("method selection = %x, want 0502", methodSel)
	}

	// RFC 1929 subnegotiation: username = "profile~work.pool~de", password = "secret"
	user := "profile~work.pool~de"
	pass := "secret"
	var authReq bytes.Buffer
	authReq.WriteByte(0x01)
	authReq.WriteByte(byte(len(user)))
	authReq.WriteString(user)
	authReq.WriteByte(byte(len(pass)))
	authReq.WriteString(pass)
	if _, err := conn.Write(authReq.Bytes()); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	var authRep [2]byte
	if _, err := io.ReadFull(conn, authRep[:]); err != nil {
		t.Fatalf("read auth rep: %v", err)
	}
	if authRep != [2]byte{0x01, 0x00} {
		t.Fatalf("auth reply = %x, want 0100", authRep)
	}

	// CONNECT Domain: api.internal:8443
	domain := "api.internal"
	var req bytes.Buffer
	req.Write([]byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))})
	req.WriteString(domain)
	_ = binary.Write(&req, binary.BigEndian, uint16(8443))
	if _, err := conn.Write(req.Bytes()); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		t.Fatalf("CONNECT failed: %x", rep)
	}

	b.mu.Lock()
	if len(b.dials) != 1 {
		b.mu.Unlock()
		t.Fatalf("expected 1 dial, got %d", len(b.dials))
	}
	rec := b.dials[0]
	b.mu.Unlock()

	if rec.network != "tcp" || rec.addr != "api.internal:8443" {
		t.Fatalf("unexpected dial target: %s %s", rec.network, rec.addr)
	}
	if rec.subj.ID != "work" || rec.subj.Profile != "work" || rec.subj.Pool != "de" || rec.subj.AuthMethod != "username-tags" {
		t.Fatalf("unexpected Subject: %+v", rec.subj)
	}
}

func TestMixedSOCKS5UDPAssociate(t *testing.T) {
	// Target UDP echo server
	echoUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	defer echoUDP.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := echoUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echoUDP.WriteTo(buf[:n], raddr)
		}
	}()

	b := &mockBackend{
		onDialPacket: func(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error) {
			return net.ListenPacket("udp", "127.0.0.1:0")
		},
	}
	_, addr := startTestMixed(t, b)

	tcpConn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer tcpConn.Close()

	// Greeting: NO AUTH
	_, _ = tcpConn.Write([]byte{0x05, 0x01, 0x00})
	var methodSel [2]byte
	if _, err := io.ReadFull(tcpConn, methodSel[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}

	// UDP ASSOCIATE 0.0.0.0:0
	_, _ = tcpConn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(tcpConn, rep[:]); err != nil {
		t.Fatalf("read UDP associate reply: %v", err)
	}
	if rep[0] != 0x05 || rep[1] != 0x00 || rep[3] != 0x01 {
		t.Fatalf("UDP associate failed: %x", rep)
	}
	relayIP := net.IP(rep[4:8])
	relayPort := int(binary.BigEndian.Uint16(rep[8:10]))
	relayAddr := &net.UDPAddr{IP: relayIP, Port: relayPort}

	clientUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("client udp listen: %v", err)
	}
	defer clientUDP.Close()

	echoAddr := echoUDP.LocalAddr().(*net.UDPAddr)
	payload := []byte("hello-socks5-udp")
	pkt := buildSOCKS5UDPPacket(echoAddr, payload)
	if _, err := clientUDP.WriteTo(pkt, relayAddr); err != nil {
		t.Fatalf("write udp: %v", err)
	}

	_ = clientUDP.SetReadDeadline(time.Now().Add(3 * time.Second))
	respBuf := make([]byte, 2048)
	n, _, err := clientUDP.ReadFrom(respBuf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	_, srcIP, srcPort, gotPayload, ok := parseSOCKS5UDPPacket(respBuf[:n])
	if !ok {
		t.Fatalf("failed to parse SOCKS5 UDP response packet")
	}
	srcAddr := &net.UDPAddr{IP: srcIP, Port: int(srcPort)}
	if srcAddr.String() != echoAddr.String() {
		t.Fatalf("srcAddr = %s, want %s", srcAddr, echoAddr)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Fatalf("udp payload = %q, want %q", gotPayload, payload)
	}
}

type muxDeadlineConn struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Time
}

func (c *muxDeadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func TestMixedServeConnSetsHandshakeDeadline(t *testing.T) {
	m := NewMixed(&mockBackend{})
	c1, c2 := net.Pipe()
	dc := &muxDeadlineConn{Conn: c1}
	done := make(chan error, 1)
	go func() {
		done <- m.ServeConn(context.Background(), dc)
	}()
	_ = c2.Close()
	<-done

	dc.mu.Lock()
	defer dc.mu.Unlock()
	if len(dc.deadlines) == 0 || dc.deadlines[0].IsZero() {
		t.Fatalf("expected non-zero handshake SetReadDeadline, got %v", dc.deadlines)
	}
}

func TestMixedUnsupportedProtocol(t *testing.T) {
	b := &mockBackend{}
	m := NewMixed(b)

	c1, c2 := net.Pipe()
	defer c2.Close()

	go func() {
		_, _ = c2.Write([]byte{0x16, 0x03, 0x01, 0x00})
	}()

	err := m.ServeConn(context.Background(), c1)
	if !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("ServeConn err = %v, want ErrUnsupportedProtocol", err)
	}
}

type signalingListener struct {
	net.Listener
	entered chan struct{}
}

func (s signalingListener) Accept() (net.Conn, error) { close(s.entered); return s.Listener.Accept() }

func TestExternalListenerShutdownJoinsHTTP(t *testing.T) {
	for range 20 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		m := NewMixed(&mockBackend{})
		entered, done := make(chan struct{}), make(chan error, 1)
		go func() { done <- m.Serve(signalingListener{ln, entered}) }()
		<-entered
		ln.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("Serve stuck")
		}
		select {
		case <-m.baseCtx.Done():
		default:
			t.Fatal("listener context alive")
		}
		joined := make(chan struct{})
		go func() { m.activeWg.Wait(); close(joined) }()
		select {
		case <-joined:
		case <-time.After(time.Second):
			t.Fatal("HTTP worker alive")
		}
	}
}
