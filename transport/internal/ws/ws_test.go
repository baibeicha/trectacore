package ws

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func readServerFrame(r io.Reader) (fin bool, opcode byte, masked bool, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0F
	masked = (hdr[1] & 0x80) != 0
	plen := uint64(hdr[1] & 0x7F)
	switch plen {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(r, mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, int(plen))
	if plen > 0 {
		if _, err = io.ReadFull(r, payload); err != nil {
			return
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
	}
	return
}

func writeServerFrame(w io.Writer, fin bool, opcode byte, payload []byte) error {
	var hdr [10]byte
	if fin {
		hdr[0] = 0x80 | opcode
	} else {
		hdr[0] = opcode
	}
	n := len(payload)
	hdrLen := 2
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}
	if _, err := w.Write(hdr[:hdrLen]); err != nil {
		return err
	}
	if n > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func TestUpgradeHTTPTestEcho(t *testing.T) {
	var gotHeader string
	var gotHost string
	var gotPath string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Custom")
		gotHost = r.Host
		gotPath = r.URL.Path

		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("ResponseWriter does not implement http.Hijacker")
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			t.Fatalf("hijack: %v", err)
		}
		defer conn.Close()

		key := r.Header.Get("Sec-WebSocket-Key")
		accept := testAccept(key)
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + accept + "\r\n\r\n")
		// Also test trailing frame buffered with HTTP response!
		_ = brw.Flush()

		for {
			fin, op, masked, payload, err := readServerFrame(brw)
			if err != nil {
				return
			}
			if !masked {
				t.Errorf("client frame was not masked")
			}
			if op == opClose {
				_ = writeServerFrame(conn, true, opClose, payload)
				return
			}
			if op == opBinary && fin {
				_ = writeServerFrame(conn, true, opBinary, payload)
			}
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	wsConn, err := Upgrade(context.Background(), raw, "example.com", "/ws-test", map[string]string{
		"X-Custom": "hello-ws",
	})
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	defer wsConn.Close()

	if gotHost != "example.com" || gotPath != "/ws-test" || gotHeader != "hello-ws" {
		t.Fatalf("unexpected request metadata: host=%q path=%q header=%q", gotHost, gotPath, gotHeader)
	}

	msg := []byte("hello websocket world")
	if _, err := wsConn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(wsConn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("echo mismatch: got %q want %q", buf, msg)
	}

	// Test medium payload (126-byte extended length, > 125 bytes)
	med := bytes.Repeat([]byte("A"), 300)
	if _, err := wsConn.Write(med); err != nil {
		t.Fatalf("Write med: %v", err)
	}
	medBuf := make([]byte, len(med))
	if _, err := io.ReadFull(wsConn, medBuf); err != nil {
		t.Fatalf("ReadFull med: %v", err)
	}
	if !bytes.Equal(medBuf, med) {
		t.Fatalf("medium echo mismatch")
	}
}

func TestUpgradeRejectsBadAccept(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		br := bufio.NewReader(c2)
		_, _ = http.ReadRequest(br)
		_, _ = io.WriteString(c2, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: wrong-accept\r\n\r\n")
	}()

	_, err := Upgrade(context.Background(), c1, "example.com", "/", nil)
	if err == nil {
		t.Fatal("expected error for bad Sec-WebSocket-Accept")
	}
}

func TestFragmentedPingPongAndClose(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		br := bufio.NewReader(c2)
		req, err := http.ReadRequest(br)
		if err != nil {
			t.Errorf("ReadRequest: %v", err)
			return
		}
		accept := testAccept(req.Header.Get("Sec-WebSocket-Key"))
		// Send HTTP 101 + first fragment + Ping + second fragment in one stream.
		_, _ = io.WriteString(c2, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: "+accept+"\r\n\r\n")

		// Fragment 1 (FIN=0, opBinary)
		_ = writeServerFrame(c2, false, opBinary, []byte("part1-"))
		// Interleaved Ping
		_ = writeServerFrame(c2, true, opPing, []byte("ping!"))

		// Expect Pong from client
		fin, op, masked, pongPayload, err := readServerFrame(br)
		if err != nil {
			t.Errorf("readServerFrame pong: %v", err)
			return
		}
		if !fin || op != opPong || !masked || string(pongPayload) != "ping!" {
			t.Errorf("unexpected pong: fin=%v op=%d masked=%v payload=%q", fin, op, masked, pongPayload)
		}

		// Fragment 2 (FIN=1, opContinuation)
		_ = writeServerFrame(c2, true, opContinuation, []byte("part2"))

		// Wait for client Close frame
		fin, op, masked, _, err = readServerFrame(br)
		if err != nil {
			t.Errorf("readServerFrame close: %v", err)
			return
		}
		if !fin || op != opClose || !masked {
			t.Errorf("expected masked close frame, got fin=%v op=%d masked=%v", fin, op, masked)
		}
	}()

	wsConn, err := Upgrade(context.Background(), c1, "pipe.local", "/", nil)
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}

	got := make([]byte, len("part1-part2"))
	if _, err := io.ReadFull(wsConn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != "part1-part2" {
		t.Fatalf("got %q want %q", got, "part1-part2")
	}

	if err := wsConn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	<-done
}

func TestConcurrentReadWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()

	go func() {
		br := bufio.NewReader(c2)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		accept := testAccept(req.Header.Get("Sec-WebSocket-Key"))
		_, _ = io.WriteString(c2, "HTTP/1.1 101 Switching Protocols\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: "+accept+"\r\n\r\n")

		for {
			fin, op, _, payload, err := readServerFrame(br)
			if err != nil || op == opClose {
				return
			}
			if op == opBinary && fin {
				if err := writeServerFrame(c2, true, opBinary, payload); err != nil {
					return
				}
			}
		}
	}()

	wsConn, err := Upgrade(context.Background(), c1, "pipe.local", "/", nil)
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	defer wsConn.Close()

	const count = 20
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			if _, err := wsConn.Write([]byte("12345678")); err != nil {
				t.Errorf("Write %d: %v", i, err)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		buf := make([]byte, 8)
		for i := 0; i < count; i++ {
			if _, err := io.ReadFull(wsConn, buf); err != nil {
				t.Errorf("Read %d: %v", i, err)
				return
			}
		}
	}()

	wg.Wait()
}
