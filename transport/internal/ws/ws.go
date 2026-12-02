// Package ws implements a minimal pure-stdlib RFC 6455 client WebSocket
// net.Conn wrapper for tunneling transports.
package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA

	maxControlPayload = 125
)

// Upgrade performs an RFC 6455 HTTP/1.1 Upgrade handshake over conn and returns
// a net.Conn that frames Reads and Writes as WebSocket binary frames.
func Upgrade(ctx context.Context, conn net.Conn, host, path string, headers map[string]string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("ws: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	var keyBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, keyBytes[:]); err != nil {
		return nil, fmt.Errorf("ws: generate key: %w", err)
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", path)
	if host != "" {
		fmt.Fprintf(&reqBuf, "Host: %s\r\n", host)
	}
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		switch lk {
		case "", "host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version":
			continue
		default:
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")

	// Enforce context deadline/cancellation during handshake.
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = conn.SetDeadline(time.Now())
			case <-stopWatch:
			}
		}()
	}

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("ws: write upgrade request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("ws: read upgrade response: %w", err)
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("ws: unexpected status %d %s", resp.StatusCode, resp.Status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return nil, fmt.Errorf("ws: invalid Upgrade header %q", resp.Header.Get("Upgrade"))
	}
	if !headerContainsToken(resp.Header.Get("Connection"), "upgrade") {
		return nil, fmt.Errorf("ws: invalid Connection header %q", resp.Header.Get("Connection"))
	}

	expectedAccept := computeAccept(wsKey)
	if resp.Header.Get("Sec-WebSocket-Accept") != expectedAccept {
		return nil, fmt.Errorf("ws: invalid Sec-WebSocket-Accept %q", resp.Header.Get("Sec-WebSocket-Accept"))
	}

	return &wsConn{
		conn: conn,
		br:   br,
	}, nil
}

func computeAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

type wsConn struct {
	conn net.Conn
	br   *bufio.Reader

	readMu   sync.Mutex
	readBuf  []byte
	inFrag   bool
	peerEOF  bool

	writeMu   sync.Mutex
	closeOnce sync.Once
}

func (c *wsConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readBuf) == 0 {
		if c.peerEOF {
			return 0, io.EOF
		}
		if err := c.readNextFrame(); err != nil {
			return 0, err
		}
	}

	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *wsConn) readNextFrame() error {
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return err
		}

		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7F)

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return err
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return err
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}

		if payloadLen > 64*1024*1024 {
			return errors.New("ws: frame payload exceeds 64 MiB limit")
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return err
			}
		}

		payload := make([]byte, int(payloadLen))
		if payloadLen > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return err
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i%4]
				}
			}
		}

		switch opcode {
		case opPing:
			if len(payload) > maxControlPayload {
				return errors.New("ws: ping payload too large")
			}
			// Best-effort pong reply.
			_ = c.writeFrame(opPong, payload)
			continue
		case opPong:
			continue
		case opClose:
			c.peerEOF = true
			// Reply with close frame if we haven't closed yet.
			_ = c.writeCloseFrame(1000)
			return io.EOF
		case opText, opBinary:
			if c.inFrag {
				return errors.New("ws: unexpected data frame while fragmented")
			}
			c.inFrag = !fin
			if len(payload) > 0 {
				c.readBuf = append(c.readBuf, payload...)
				return nil
			}
			if fin {
				// Empty single-frame message: continue waiting for data.
				continue
			}
		case opContinuation:
			if !c.inFrag {
				return errors.New("ws: unexpected continuation frame")
			}
			c.inFrag = !fin
			if len(payload) > 0 {
				c.readBuf = append(c.readBuf, payload...)
				return nil
			}
		default:
			return fmt.Errorf("ws: unsupported opcode 0x%x", opcode)
		}
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	if err := c.writeFrame(opBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var hdr [14]byte
	hdr[0] = 0x80 | opcode // FIN = 1
	n := len(payload)
	hdrLen := 2

	switch {
	case n <= 125:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	var maskKey [4]byte
	if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
		return fmt.Errorf("ws: generate mask: %w", err)
	}
	copy(hdr[hdrLen:hdrLen+4], maskKey[:])
	hdrLen += 4

	frame := make([]byte, hdrLen+n)
	copy(frame[:hdrLen], hdr[:hdrLen])
	for i := 0; i < n; i++ {
		frame[hdrLen+i] = payload[i] ^ maskKey[i%4]
	}

	_, err := c.conn.Write(frame)
	return err
}

func (c *wsConn) writeCloseFrame(code uint16) error {
	var body [2]byte
	binary.BigEndian.PutUint16(body[:], code)
	return c.writeFrame(opClose, body[:])
}

func (c *wsConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.writeCloseFrame(1000)
		err = c.conn.Close()
	})
	return err
}

func (c *wsConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *wsConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *wsConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *wsConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *wsConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
