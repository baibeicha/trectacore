package ss2022

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
)

type mockSS2022Server struct {
	tcpLn  net.Listener
	udpPC  net.PacketConn
	spec   cipherSpec
	psk    []byte
	replay *saltFilter
	wg     sync.WaitGroup
}

func newMockSS2022Server(t *testing.T, method string, psk []byte) *mockSS2022Server {
	t.Helper()
	cspec := supportedCiphers[method]

	var (
		tcpLn net.Listener
		udpPC net.PacketConn
		err   error
	)
	for i := 0; i < 64; i++ {
		udpPC, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		tcpLn, err = net.Listen("tcp", udpPC.LocalAddr().String())
		if err == nil {
			break
		}
		_ = udpPC.Close()
		udpPC = nil
	}
	if tcpLn == nil || udpPC == nil {
		t.Fatalf("dual tcp+udp listen: %v", err)
	}

	s := &mockSS2022Server{
		tcpLn:  tcpLn,
		udpPC:  udpPC,
		spec:   cspec,
		psk:    psk,
		replay: newSaltFilter(maxSalts),
	}

	s.wg.Add(2)
	go s.serveTCP()
	go s.serveUDP()
	t.Cleanup(s.Close)
	return s
}

func (s *mockSS2022Server) Addr() string {
	return s.tcpLn.Addr().String()
}

func (s *mockSS2022Server) Close() {
	_ = s.tcpLn.Close()
	_ = s.udpPC.Close()
	s.wg.Wait()
}

func (s *mockSS2022Server) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			return
		}
		go s.handleTCP(conn)
	}
}

func (s *mockSS2022Server) handleTCP(raw net.Conn) {
	defer raw.Close()

	// 1. Read client salt.
	reqSalt := make([]byte, s.spec.saltSize)
	if _, err := io.ReadFull(raw, reqSalt); err != nil {
		return
	}
	if !s.replay.Add(reqSalt) {
		return
	}
	rAEAD, err := deriveSessionAEAD(s.spec, s.psk, reqSalt)
	if err != nil {
		return
	}
	var rNonce [nonceSize]byte
	overhead := rAEAD.Overhead()

	// 2. Read fixed header.
	encFixed := make([]byte, tcpHeaderFixedSize+overhead)
	if _, err := io.ReadFull(raw, encFixed); err != nil {
		return
	}
	fixed, err := rAEAD.Open(nil, rNonce[:], encFixed, nil)
	if err != nil {
		return
	}
	incrementNonce(&rNonce)
	if fixed[0] != streamTypeClient {
		return
	}
	varLen := int(binary.BigEndian.Uint16(fixed[9:11]))

	// 3. Read variable header.
	encVar := make([]byte, varLen+overhead)
	if _, err := io.ReadFull(raw, encVar); err != nil {
		return
	}
	varPlain, err := rAEAD.Open(nil, rNonce[:], encVar, nil)
	if err != nil {
		return
	}
	incrementNonce(&rNonce)

	// Parse addr + padLen(2) + padding + initialPayload
	_, rest, err := decodeAddr(varPlain)
	if err != nil || len(rest) < 2 {
		return
	}
	padLen := int(binary.BigEndian.Uint16(rest[:2]))
	if len(rest) < 2+padLen {
		return
	}
	initPayload := rest[2+padLen:]

	// 4. Prepare server response stream.
	srvSalt := make([]byte, s.spec.saltSize)
	_, _ = rand.Read(srvSalt)
	wAEAD, err := deriveSessionAEAD(s.spec, s.psk, srvSalt)
	if err != nil {
		return
	}
	var wNonce [nonceSize]byte

	// Send server salt + response fixed header (initialLen = len(initPayload)).
	respFixedLen := 1 + 8 + s.spec.saltSize + 2
	respFixed := make([]byte, respFixedLen)
	respFixed[0] = streamTypeServer
	binary.BigEndian.PutUint64(respFixed[1:9], uint64(time.Now().Unix()))
	copy(respFixed[9:9+s.spec.saltSize], reqSalt)
	binary.BigEndian.PutUint16(respFixed[9+s.spec.saltSize:], uint16(len(initPayload)))

	var respBuf bytes.Buffer
	respBuf.Write(srvSalt)
	respBuf.Write(wAEAD.Seal(nil, wNonce[:], respFixed, nil))
	incrementNonce(&wNonce)
	if len(initPayload) > 0 {
		respBuf.Write(wAEAD.Seal(nil, wNonce[:], initPayload, nil))
		incrementNonce(&wNonce)
	}
	if _, err := raw.Write(respBuf.Bytes()); err != nil {
		return
	}

	// 5. Echo subsequent chunks.
	for {
		encLen := make([]byte, 2+overhead)
		if _, err := io.ReadFull(raw, encLen); err != nil {
			return
		}
		lp, err := rAEAD.Open(nil, rNonce[:], encLen, nil)
		if err != nil {
			return
		}
		incrementNonce(&rNonce)
		plen := int(binary.BigEndian.Uint16(lp))
		if plen == 0 {
			continue
		}
		encP := make([]byte, plen+overhead)
		if _, err := io.ReadFull(raw, encP); err != nil {
			return
		}
		plain, err := rAEAD.Open(nil, rNonce[:], encP, nil)
		if err != nil {
			return
		}
		incrementNonce(&rNonce)

		// Write back encrypted chunk.
		var out bytes.Buffer
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(plain)))
		out.Write(wAEAD.Seal(nil, wNonce[:], lb[:], nil))
		incrementNonce(&wNonce)
		out.Write(wAEAD.Seal(nil, wNonce[:], plain, nil))
		incrementNonce(&wNonce)
		if _, err := raw.Write(out.Bytes()); err != nil {
			return
		}
	}
}

func (s *mockSS2022Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	var srvPktID atomic.Uint64
	var srvSIDBuf [8]byte
	_, _ = rand.Read(srvSIDBuf[:])
	srvSID := binary.BigEndian.Uint64(srvSIDBuf[:])

	for {
		n, clientAddr, err := s.udpPC.ReadFrom(buf)
		if err != nil {
			return
		}
		clientSID, _, body, err := openUDPPacket(s.spec, s.psk, buf[:n])
		if err != nil || len(body) < 1+8+2 || body[0] != streamTypeClient {
			continue
		}
		padLen := int(binary.BigEndian.Uint16(body[9:11]))
		if len(body) < 11+padLen {
			continue
		}
		dstAddr, payload, err := decodeAddr(body[11+padLen:])
		if err != nil {
			continue
		}

		hdr, err := encodeAddr(dstAddr.String())
		if err != nil {
			continue
		}
		var respBody bytes.Buffer
		respBody.WriteByte(streamTypeServer)
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(time.Now().Unix()))
		respBody.Write(ts[:])
		var sid [8]byte
		binary.BigEndian.PutUint64(sid[:], clientSID)
		respBody.Write(sid[:])
		var pl [2]byte
		binary.BigEndian.PutUint16(pl[:], 0)
		respBody.Write(pl[:])
		respBody.Write(hdr)
		respBody.Write(payload)

		pktID := srvPktID.Add(1) - 1
		respPkt, err := sealUDPPacket(s.spec, s.psk, srvSID, pktID, respBody.Bytes())
		if err != nil {
			continue
		}
		_, _ = s.udpPC.WriteTo(respPkt, clientAddr)
	}
}

func TestSS2022TCPAndUDPAllCiphers(t *testing.T) {
	ciphers := []struct {
		method  string
		keySize int
	}{
		{"2022-blake3-aes-128-gcm", 16},
		{"2022-blake3-aes-256-gcm", 32},
		{"2022-blake3-chacha20-poly1305", 32},
	}

	reg := transport.NewRegistry()
	Register(reg)

	for _, tc := range ciphers {
		t.Run(tc.method, func(t *testing.T) {
			psk := make([]byte, tc.keySize)
			_, _ = rand.Read(psk)
			pskB64 := base64.StdEncoding.EncodeToString(psk)

			srv := newMockSS2022Server(t, tc.method, psk)

			d, err := reg.Build(transport.Spec{
				Type:         tc.method,
				Addr:         srv.Addr(),
				Method:       tc.method,
				PreSharedKey: pskB64,
				Timeout:      5 * time.Second,
			})
			if err != nil {
				t.Fatalf("Build: %v", err)
			}

			// TCP test.
			conn, err := d.DialContext(context.Background(), "tcp", "example.com:443")
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			payload := make([]byte, 70*1024) // > 65535 to test multi-chunk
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
			pc, err := pd.DialPacket(context.Background(), "1.1.1.1:53")
			if err != nil {
				t.Fatalf("DialPacket: %v", err)
			}
			defer pc.Close()

			target := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}
			msg := []byte("ss2022-udp-ping")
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
			if src.String() != "1.1.1.1:53" {
				t.Fatalf("UDP src addr mismatch: got %q", src.String())
			}
		})
	}
}

func TestSS2022DialOnConnAndHelpers(t *testing.T) {
	if !IsMethod2022("2022-blake3-aes-256-gcm") || IsMethod2022("aes-256-gcm") {
		t.Fatal("IsMethod2022 returned unexpected result")
	}

	psk := make([]byte, 16)
	_, _ = rand.Read(psk)
	srv := newMockSS2022Server(t, "2022-blake3-aes-128-gcm", psk)

	d, err := New(Config{
		Addr:         srv.Addr(),
		Method:       "2022-blake3-aes-128-gcm",
		PreSharedKey: "identity:" + base64.StdEncoding.EncodeToString(psk),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	raw, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	oc, err := d.DialOnConn(context.Background(), raw, "tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatalf("DialOnConn: %v", err)
	}
	_, _ = oc.Write([]byte("hello-2022"))
	got := make([]byte, 10)
	if _, err := io.ReadFull(oc, got); err != nil || string(got) != "hello-2022" {
		t.Fatalf("DialOnConn echo failed: %q, %v", got, err)
	}
	_ = oc.Close()
}
