package trectacore

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/ssrf"
)

func TestEngineResolvePacketTargetAndSOCKS5UDPSSRFBlock(t *testing.T) {
	eng, err := New(&Config{
		SSRF: SSRFConfig{
			DenyPrivateNetworks: true,
			DenyPorts:           []uint16{25},
		},
		Outbounds: []OutboundConfig{{Name: "direct", Type: "direct"}},
		Routes: []RouteConfig{
			{Match: MatchRule{ExactDomains: []string{"blocked.corp"}}, Outbound: "block"},
		},
		DefaultOutbound: "direct",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	subj := pipeline.Subject{ID: "test-user"}

	if _, err := eng.ResolvePacketTarget(context.Background(), subj, "127.0.0.1", 53); !errors.Is(err, ssrf.ErrBlocked) {
		t.Fatalf("expected ssrf.ErrBlocked for 127.0.0.1:53, got %v", err)
	}
	if _, err := eng.ResolvePacketTarget(context.Background(), subj, "8.8.8.8", 25); !errors.Is(err, ssrf.ErrBlocked) {
		t.Fatalf("expected ssrf.ErrBlocked for denied port 25, got %v", err)
	}
	if _, err := eng.ResolvePacketTarget(context.Background(), subj, "blocked.corp", 53); !errors.Is(err, ErrOutboundBlocked) {
		t.Fatalf("expected ErrOutboundBlocked for blocked.corp, got %v", err)
	}
	addr, err := eng.ResolvePacketTarget(context.Background(), subj, "8.8.8.8", 53)
	if err != nil || addr == nil || addr.Port != 53 {
		t.Fatalf("expected 8.8.8.8:53 to resolve, got addr=%v err=%v", addr, err)
	}

	// End-to-end SOCKS5 UDP ASSOCIATE through inbound.NewMixed(eng):
	// a datagram targeting 127.0.0.1:<echoPort> must be dropped by SSRF guard.
	echoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo udp: %v", err)
	}
	defer echoPC.Close()
	echoAddr := echoPC.LocalAddr().(*net.UDPAddr)

	var echoHits atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := echoPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if n > 0 {
				echoHits.Add(1)
			}
		}
	}()

	mixed := inbound.NewMixed(eng)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mixed: %v", err)
	}
	defer ln.Close()
	go func() { _ = mixed.Serve(ln) }()

	ctrlConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial mixed: %v", err)
	}
	defer ctrlConn.Close()
	_ = ctrlConn.SetDeadline(time.Now().Add(3 * time.Second))

	// SOCKS5 greeting: version 5, 1 method, no-auth (0x00)
	if _, err := ctrlConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(ctrlConn, methodResp[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}
	// UDP ASSOCIATE 0.0.0.0:0
	if _, err := ctrlConn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("write UDP ASSOCIATE: %v", err)
	}
	var assocResp [10]byte
	if _, err := io.ReadFull(ctrlConn, assocResp[:]); err != nil {
		t.Fatalf("read UDP ASSOCIATE reply: %v", err)
	}
	if assocResp[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE failed with rep=0x%02x", assocResp[1])
	}
	relayPort := binary.BigEndian.Uint16(assocResp[8:10])
	relayAddr := &net.UDPAddr{IP: net.IP(assocResp[4:8]), Port: int(relayPort)}

	clientUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()

	// Build SOCKS5 UDP packet targeting 127.0.0.1:echoAddr.Port
	pkt := make([]byte, 0, 32)
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x01)
	pkt = append(pkt, echoAddr.IP.To4()...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(echoAddr.Port))
	pkt = append(pkt, pb[:]...)
	pkt = append(pkt, []byte("ssrf-probe")...)

	if _, err := clientUDP.WriteTo(pkt, relayAddr); err != nil {
		t.Fatalf("write udp packet: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if echoHits.Load() != 0 {
		t.Fatalf("expected 0 echo hits for SSRF-blocked SOCKS5 UDP target, got %d", echoHits.Load())
	}
}

func TestEngineHandleConnectIPv6AndInvalidPort(t *testing.T) {
	eng, err := New(&Config{
		SSRF: SSRFConfig{
			DenyPrivateNetworks: true,
		},
		Outbounds:       []OutboundConfig{{Name: "direct", Type: "direct"}},
		DefaultOutbound: "direct",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	// Bare IPv6 loopback [::1] without port must be parsed as [::1]:443 and blocked (403), not 400 or port 0.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodConnect, "http://[::1]", nil)
	req.Host = "[::1]"
	eng.serveProxyHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CONNECT [::1] status = %d, want 403 (body=%q)", rec.Code, rec.Body.String())
	}

	// Invalid / out-of-range / zero ports must be rejected with 400 Bad Request.
	for _, badHost := range []string{"example.com:99999", "example.com:abc", "example.com:0"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodConnect, "http://"+badHost, nil)
		req.Host = badHost
		eng.serveProxyHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("CONNECT %s status = %d, want 400", badHost, rec.Code)
		}
	}

	// DialTarget and DialTargetPacket must also reject invalid ports.
	if _, err := eng.DialTarget(context.Background(), pipeline.Subject{ID: "u"}, "tcp", "example.com:99999"); err == nil {
		t.Fatal("expected DialTarget error for port 99999")
	}
	if _, err := eng.DialTargetPacket(context.Background(), pipeline.Subject{ID: "u"}, "example.com:0"); err == nil {
		t.Fatal("expected DialTargetPacket error for port 0")
	}
}

func TestEngineMITMInnerHostBypassBlocked(t *testing.T) {
	eng, err := New(&Config{
		SSRF: SSRFConfig{
			DenyPrivateNetworks: true,
			DenyPorts:           []uint16{25},
		},
		Outbounds: []OutboundConfig{{Name: "direct", Type: "direct"}},
		Routes: []RouteConfig{
			{Match: MatchRule{ExactDomains: []string{"blocked.corp"}}, Outbound: "block"},
		},
		DefaultOutbound: "direct",
		MITM: MITMConfig{
			Enabled: true,
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = eng.Shutdown(context.Background()) }()

	proxySrv := httptest.NewServer(http.HandlerFunc(eng.serveProxyHTTP))
	defer proxySrv.Close()
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	for _, spoofHost := range []string{"127.0.0.1:8080", "blocked.corp:25"} {
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		if _, err := io.WriteString(conn, "CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"); err != nil {
			conn.Close()
			t.Fatalf("write CONNECT: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			conn.Close()
			t.Fatalf("read CONNECT resp: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			conn.Close()
			t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
		}

		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         "allowed.example",
			InsecureSkipVerify: true,
		})
		if err := tlsConn.Handshake(); err != nil {
			conn.Close()
			t.Fatalf("tls handshake: %v", err)
		}

		if _, err := io.WriteString(tlsConn, "GET / HTTP/1.1\r\nHost: "+spoofHost+"\r\n\r\n"); err != nil {
			tlsConn.Close()
			t.Fatalf("write inner request: %v", err)
		}
		innerResp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
		if err != nil {
			tlsConn.Close()
			t.Fatalf("read inner resp for %s: %v", spoofHost, err)
		}
		innerResp.Body.Close()
		tlsConn.Close()
		if innerResp.StatusCode != http.StatusForbidden {
			t.Fatalf("inner Host %s status = %d, want 403", spoofHost, innerResp.StatusCode)
		}
	}
}
