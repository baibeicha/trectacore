package vless

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/chain"
)

const testUUIDStr = "12345678-1234-1234-1234-123456789abc"

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vless.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"vless.test", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startMockVLESSServer(t *testing.T, expectedUUID [16]byte, useTLS, useWS bool, addons []byte) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if useTLS {
		ln = tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{selfSignedCert(t)},
			NextProtos:   []string{"http/1.1"},
		})
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockVLESSConn(c, expectedUUID, useWS, addons)
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func handleMockVLESSConn(c net.Conn, expectedUUID [16]byte, useWS bool, addons []byte) {
	defer c.Close()

	var rw io.ReadWriteCloser = c
	if useWS {
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		key := req.Header.Get("Sec-WebSocket-Key")
		h := sha1.New()
		_, _ = io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
		accept := base64.StdEncoding.EncodeToString(h.Sum(nil))
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: "+accept+"\r\n\r\n")
		rw = &mockWSStream{conn: c, br: br}
	}

	handleVLESSStream(rw, rw, expectedUUID, addons)
}

func handleVLESSStream(r io.Reader, w io.Writer, expectedUUID [16]byte, addons []byte) {
	br := bufio.NewReader(r)

	// [version][16-byte UUID][addonsLen]
	var head [18]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return
	}
	if head[0] != vlessVersion || !bytes.Equal(head[1:17], expectedUUID[:]) {
		return
	}
	if head[17] > 0 {
		skip := make([]byte, int(head[17]))
		if _, err := io.ReadFull(br, skip); err != nil {
			return
		}
	}

	var cmdPortAtyp [4]byte
	if _, err := io.ReadFull(br, cmdPortAtyp[:]); err != nil {
		return
	}
	cmd := cmdPortAtyp[0]
	atyp := cmdPortAtyp[3]
	switch atyp {
	case atypIPv4:
		var ip4 [4]byte
		if _, err := io.ReadFull(br, ip4[:]); err != nil {
			return
		}
	case atypIPv6:
		var ip6 [16]byte
		if _, err := io.ReadFull(br, ip6[:]); err != nil {
			return
		}
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
	default:
		return
	}

	// Send VLESS response header: [0x00][addonsLen][addons...]
	respHdr := make([]byte, 2+len(addons))
	respHdr[0] = vlessVersion
	respHdr[1] = byte(len(addons))
	copy(respHdr[2:], addons)
	if _, err := w.Write(respHdr); err != nil {
		return
	}

	switch cmd {
	case cmdTCP:
		buf := make([]byte, 4096)
		for {
			n, err := br.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
			}
			if err != nil {
				return
			}
		}
	case cmdUDP:
		for {
			var lenBuf [2]byte
			if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
				return
			}
			plen := int(binary.BigEndian.Uint16(lenBuf[:]))
			payload := make([]byte, plen)
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			frame := make([]byte, 2+plen)
			copy(frame[:2], lenBuf[:])
			copy(frame[2:], payload)
			if _, err := w.Write(frame); err != nil {
				return
			}
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
		}
	}
}

type mockWSStream struct {
	conn net.Conn
	br   *bufio.Reader
	buf  []byte
}

func (m *mockWSStream) Read(p []byte) (int, error) {
	for len(m.buf) == 0 {
		var hdr [2]byte
		if _, err := io.ReadFull(m.br, hdr[:]); err != nil {
			return 0, err
		}
		op := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		plen := uint64(hdr[1] & 0x7F)
		if plen == 126 {
			var ext [2]byte
			if _, err := io.ReadFull(m.br, ext[:]); err != nil {
				return 0, err
			}
			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(m.br, mask[:]); err != nil {
				return 0, err
			}
		}
		payload := make([]byte, int(plen))
		if plen > 0 {
			if _, err := io.ReadFull(m.br, payload); err != nil {
				return 0, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= mask[i%4]
				}
			}
		}
		if op == 0x8 {
			return 0, io.EOF
		}
		if op == 0x2 || op == 0x1 || op == 0x0 {
			m.buf = append(m.buf, payload...)
		}
	}
	n := copy(p, m.buf)
	m.buf = m.buf[n:]
	return n, nil
}

func (m *mockWSStream) Write(p []byte) (int, error) {
	var hdr [4]byte
	hdr[0] = 0x82
	n := len(p)
	hdrLen := 2
	if n <= 125 {
		hdr[1] = byte(n)
	} else {
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	}
	if _, err := m.conn.Write(hdr[:hdrLen]); err != nil {
		return 0, err
	}
	if n > 0 {
		if _, err := m.conn.Write(p); err != nil {
			return 0, err
		}
	}
	return n, nil
}

func (m *mockWSStream) Close() error { return m.conn.Close() }

func TestVLESSPlainTCPAndUDP(t *testing.T) {
	uuidBytes, _ := parseUUID(testUUIDStr)
	addr, stop := startMockVLESSServer(t, uuidBytes, false, false, []byte("addon"))
	defer stop()

	reg := transport.NewRegistry()
	Register(reg)

	dialerAny, err := reg.Build(transport.Spec{
		Type: "vless",
		Addr: addr,
		UUID: testUUIDStr,
	})
	if err != nil {
		t.Fatalf("Registry.Build: %v", err)
	}
	var _ chain.ConnDialer = dialerAny.(*Dialer)
	pd := dialerAny.(transport.PacketDialer)

	// TCP
	conn, err := dialerAny.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	msg := []byte("vless-tcp-hello")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("TCP mismatch: got %q want %q", got, msg)
	}
	_ = conn.Close()

	// UDP
	pc, err := pd.DialPacket(context.Background(), "8.8.4.4:53")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer pc.Close()

	udpMsg := []byte("vless-udp-packet")
	if _, err := pc.WriteTo(udpMsg, nil); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 128)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], udpMsg) {
		t.Fatalf("UDP mismatch: got %q want %q", buf[:n], udpMsg)
	}
}

func TestVLESSTLSAndWebSocket(t *testing.T) {
	uuidBytes, _ := parseUUID(testUUIDStr)
	addr, stop := startMockVLESSServer(t, uuidBytes, true, true, nil)
	defer stop()

	d, err := New(Config{
		Addr:               addr,
		UUID:               testUUIDStr,
		TLS:                true,
		ServerName:         "vless.test",
		InsecureSkipVerify: true,
		Transport:          "ws",
		Path:               "/vless-ws",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	conn, err := d.DialContext(context.Background(), "tcp", "[2001:db8::1]:80")
	if err != nil {
		t.Fatalf("DialContext TLS+WS: %v", err)
	}
	defer conn.Close()

	msg := []byte("vless-tls-ws-data")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("TLS+WS mismatch")
	}
}

func TestVLESSSplitHTTP(t *testing.T) {
	uuidBytes, _ := parseUUID(testUUIDStr)

	type session struct {
		pr *io.PipeReader
		pw *io.PipeWriter
	}
	var mu sync.Mutex
	sessions := make(map[string]*session)
	getSession := func(id string) *session {
		mu.Lock()
		defer mu.Unlock()
		s, ok := sessions[id]
		if !ok {
			pr, pw := io.Pipe()
			s = &session{pr: pr, pw: pw}
			sessions[id] = s
		}
		return s
	}

	srv := http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := strings.TrimPrefix(r.URL.Path, "/xhttp/")
			s := getSession(id)
			switch r.Method {
			case http.MethodPost:
				_, _ = io.Copy(s.pw, r.Body)
				_ = s.pw.Close()
				w.WriteHeader(http.StatusOK)
			case http.MethodGet:
				w.WriteHeader(http.StatusOK)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				handleVLESSStream(s.pr, w, uuidBytes, nil)
			default:
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			}
		}),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()

	d, err := New(Config{
		Addr:      ln.Addr().String(),
		UUID:      testUUIDStr,
		Transport: "splithttp",
		Path:      "/xhttp",
	})
	if err != nil {
		t.Fatalf("New splithttp: %v", err)
	}

	conn, err := d.DialContext(context.Background(), "tcp", "1.1.1.1:80")
	if err != nil {
		t.Fatalf("DialContext splithttp: %v", err)
	}
	defer conn.Close()

	msg := []byte("splithttp-streaming-payload")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("SplitHTTP mismatch: got %q want %q", got, msg)
	}
}

func TestVLESSDialOnConnAndInvalidUUID(t *testing.T) {
	if _, err := New(Config{Addr: "127.0.0.1:443", UUID: "not-a-uuid"}); err == nil {
		t.Fatal("expected error for invalid UUID")
	}

	uuidBytes, _ := parseUUID(testUUIDStr)
	addr, stop := startMockVLESSServer(t, uuidBytes, false, false, nil)
	defer stop()

	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}

	d, err := New(Config{Addr: addr, UUID: testUUIDStr})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tun, err := d.DialOnConn(context.Background(), raw, "tcp", "127.0.0.1:9000")
	if err != nil {
		t.Fatalf("DialOnConn: %v", err)
	}
	defer tun.Close()

	msg := []byte("vless-dial-on-conn")
	if _, err := tun.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(tun, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("DialOnConn mismatch")
	}
}

func TestVLESSRawTransport(t *testing.T) {
	uuidBytes, _ := parseUUID(testUUIDStr)
	addr, stop := startMockVLESSServer(t, uuidBytes, false, false, nil)
	defer stop()

	reg := transport.NewRegistry()
	Register(reg)

	dialerAny, err := reg.Build(transport.Spec{
		Type:      "vless",
		Addr:      addr,
		UUID:      testUUIDStr,
		Transport: "raw",
	})
	if err != nil {
		t.Fatalf("Registry.Build(raw): %v", err)
	}

	conn, err := dialerAny.DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	defer conn.Close()

	msg := []byte("vless-raw-hello")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("TCP mismatch: got %q want %q", got, msg)
	}
}
