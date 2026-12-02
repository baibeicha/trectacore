package trojan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/chain"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "trojan.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"trojan.test", "localhost"},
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

func startMockTrojanServer(t *testing.T, password string, useTLS, useWS bool) (string, func()) {
	t.Helper()
	expectedHex := fmt.Sprintf("%x", sha256.Sum224([]byte(password)))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if useTLS {
		cert := selfSignedCert(t)
		ln = tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{cert},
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
			go handleMockTrojanConn(c, expectedHex, useWS)
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func handleMockTrojanConn(c net.Conn, expectedHex string, useWS bool) {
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

	br := bufio.NewReader(rw)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasSuffix(line, "\r\n") {
		return
	}
	gotHex := strings.TrimSuffix(line, "\r\n")
	if gotHex != expectedHex {
		return // Invalid password: close immediately
	}

	var cmdBuf [1]byte
	if _, err := io.ReadFull(br, cmdBuf[:]); err != nil {
		return
	}
	targetAddr, err := readSocks5Addr(br)
	if err != nil {
		return
	}
	var crlf [2]byte
	if _, err := io.ReadFull(br, crlf[:]); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
		return
	}

	switch cmdBuf[0] {
	case cmdConnect:
		// Echo with target prefix on first read or plain echo.
		_ = targetAddr
		_, _ = io.Copy(rw, br)
	case cmdUDPAssociate:
		// Echo Trojan UDP packets back to client.
		for {
			srcAddr, err := readSocks5Addr(br)
			if err != nil {
				return
			}
			var lenCRLF [4]byte
			if _, err := io.ReadFull(br, lenCRLF[:]); err != nil {
				return
			}
			plen := int(binary.BigEndian.Uint16(lenCRLF[:2]))
			payload := make([]byte, plen)
			if _, err := io.ReadFull(br, payload); err != nil {
				return
			}
			encAddr, err := encodeSocks5Addr(srcAddr.String())
			if err != nil {
				return
			}
			resp := make([]byte, 0, len(encAddr)+4+plen)
			resp = append(resp, encAddr...)
			resp = append(resp, lenCRLF[:]...)
			resp = append(resp, payload...)
			if _, err := rw.Write(resp); err != nil {
				return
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

func TestTrojanTLSTCPAndUDP(t *testing.T) {
	addr, stop := startMockTrojanServer(t, "secret-pass", true, false)
	defer stop()

	reg := transport.NewRegistry()
	Register(reg)

	dialerAny, err := reg.Build(transport.Spec{
		Type:               "trojan",
		Addr:               addr,
		Password:           "secret-pass",
		TLS:                true,
		ServerName:         "trojan.test",
		ALPN:               []string{"http/1.1"},
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("Registry.Build: %v", err)
	}

	// Verify interfaces
	var _ chain.ConnDialer = dialerAny.(*Dialer)
	pd := dialerAny.(transport.PacketDialer)

	// TCP echo
	conn, err := dialerAny.DialContext(context.Background(), "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	msg := []byte("trojan-tcp-payload")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("TCP echo mismatch: got %q want %q", got, msg)
	}
	_ = conn.Close()

	// UDP PacketConn echo
	pc, err := pd.DialPacket(context.Background(), "8.8.8.8:53")
	if err != nil {
		t.Fatalf("DialPacket: %v", err)
	}
	defer pc.Close()

	dst := &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}
	udpMsg := []byte("dns-query-bytes")
	if _, err := pc.WriteTo(udpMsg, dst); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 128)
	n, src, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], udpMsg) {
		t.Fatalf("UDP echo mismatch: got %q want %q", buf[:n], udpMsg)
	}
	if src.String() != "8.8.8.8:53" {
		t.Fatalf("unexpected UDP src: %v", src)
	}
}

func TestTrojanWebSocketAndInvalidPassword(t *testing.T) {
	addr, stop := startMockTrojanServer(t, "correct-pw", true, true)
	defer stop()

	d, err := New(Config{
		Addr:               addr,
		Password:           "correct-pw",
		TLS:                true,
		ServerName:         "trojan.test",
		InsecureSkipVerify: true,
		Transport:          "ws",
		Path:               "/trojan-ws",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	conn, err := d.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err != nil {
		t.Fatalf("DialContext WS: %v", err)
	}
	msg := []byte("ws-trojan-echo")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("WS echo mismatch")
	}
	_ = conn.Close()

	// Invalid password rejection: server closes connection on read.
	bad, err := New(Config{
		Addr:               addr,
		Password:           "wrong-pw",
		TLS:                true,
		ServerName:         "trojan.test",
		InsecureSkipVerify: true,
		Transport:          "ws",
		Path:               "/trojan-ws",
	})
	if err != nil {
		t.Fatalf("New bad: %v", err)
	}
	badConn, err := bad.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err == nil {
		_, _ = badConn.Write([]byte("ping"))
		var one [1]byte
		_, rerr := badConn.Read(one[:])
		_ = badConn.Close()
		if rerr == nil {
			t.Fatal("expected error reading from connection with invalid password")
		}
	}
}

func TestTrojanDialOnConn(t *testing.T) {
	addr, stop := startMockTrojanServer(t, "chain-pw", false, false)
	defer stop()

	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}

	d, err := New(Config{
		Addr:     addr,
		Password: "chain-pw",
		TLS:      false,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tun, err := d.DialOnConn(context.Background(), raw, "tcp", "[::1]:8080")
	if err != nil {
		t.Fatalf("DialOnConn: %v", err)
	}
	defer tun.Close()

	msg := []byte("chained-trojan")
	if _, err := tun.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(tun, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("DialOnConn echo mismatch")
	}
}
