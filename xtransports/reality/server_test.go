package reality

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
)

type testInboundBackend struct {
	mu           sync.Mutex
	subjects     []pipeline.Subject
	dialErrors   []error
	tcpDialCalls atomic.Int32
	udpDialCalls atomic.Int32
	guard        *ssrf.Guard
	useTargetPkt bool
}

func (b *testInboundBackend) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNotFound)
}

func (b *testInboundBackend) DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
	b.tcpDialCalls.Add(1)
	b.mu.Lock()
	b.subjects = append(b.subjects, subj)
	b.mu.Unlock()

	nd := &net.Dialer{Timeout: 5 * time.Second}
	if b.guard != nil {
		nd.Control = b.guard.DialerControl()
	}
	conn, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		b.mu.Lock()
		b.dialErrors = append(b.dialErrors, err)
		b.mu.Unlock()
		return nil, err
	}
	return conn, nil
}

func (b *testInboundBackend) DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error) {
	b.udpDialCalls.Add(1)
	b.mu.Lock()
	b.subjects = append(b.subjects, subj)
	b.mu.Unlock()

	lc := net.ListenConfig{}
	if b.guard != nil {
		lc.Control = b.guard.DialerControl()
	}
	return lc.ListenPacket(ctx, "udp", "127.0.0.1:0")
}

type testTargetPacketInboundBackend struct {
	*testInboundBackend
	targetAddrs []string
}

func (b *testTargetPacketInboundBackend) DialTargetPacket(ctx context.Context, subj pipeline.Subject, addr string) (net.PacketConn, error) {
	b.mu.Lock()
	b.targetAddrs = append(b.targetAddrs, addr)
	b.mu.Unlock()
	return b.DialPacket(ctx, subj)
}

func startTCPEchoServer(t *testing.T) (string, *atomic.Int32, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen tcp: %v", err)
	}
	var conns atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), &conns, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func startUDPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket udp: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		<-done
	}
}

func startTestServer(t *testing.T, srv *Server) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	return ln.Addr().String(), func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Errorf("Serve returned error: %v", err)
		}
	}
}

func TestServerRegisterInboundAndFromSpec(t *testing.T) {
	privB64, pubB64, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatalf("GenerateX25519Keypair: %v", err)
	}
	if privB64 == "" || pubB64 == "" {
		t.Fatal("expected non-empty generated keypair")
	}

	reg := inbound.NewRegistry()
	RegisterInbound(reg)
	if !reg.Has("vless-reality") || !reg.Has("reality") {
		t.Fatal("expected vless-reality and reality to be registered")
	}

	tcpEchoAddr, _, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	backend := &testInboundBackend{}
	ls, err := reg.Build(inbound.Spec{
		Type:    "vless-reality",
		Backend: backend,
		Reality: &inbound.RealitySpec{
			PrivateKey:  privB64,
			ShortIDs:    []string{"a1b2c3d4"},
			ServerNames: []string{"www.example.com"},
			MaxTimeDiff: time.Minute,
			UUIDs:       []string{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},
		},
		Fallback: &inbound.FallbackSpec{
			Addr: "127.0.0.1:443",
		},
		Users: []inbound.UserSpec{
			{
				ID:   "alice",
				UUID: "11223344-5566-7788-99aa-bbccddeeff00",
				Tags: map[string]string{"tier": "gold"},
			},
		},
		Auth: &inbound.AuthSpec{
			Users: []inbound.UserSpec{
				{
					ID:   "bob",
					UUID: "00ffeedd-ccbb-aa99-8877-665544332211",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("reg.Build: %v", err)
	}

	srv := ls.(*Server)
	if srv.dest != "127.0.0.1:443" {
		t.Fatalf("expected fallback dest 127.0.0.1:443, got %q", srv.dest)
	}

	srvAddr, stopSrv := startTestServer(t, srv)
	defer stopSrv()

	client, err := NewFromConfig(Config{
		Addr:        srvAddr,
		UUID:        "00ffeedd-ccbb-aa99-8877-665544332211",
		ServerName:  "WWW.EXAMPLE.COM",
		PublicKey:   pubB64,
		ShortID:     "a1b2c3d4",
		Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatalf("NewFromConfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", tcpEchoAddr)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	msg := []byte("spec-round-trip")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = conn.Close()
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got %q, want %q", got, msg)
	}

	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.subjects) != 1 || backend.subjects[0].ID != "bob" || backend.subjects[0].AuthMethod != "vless-reality" {
		t.Fatalf("unexpected backend subject: %+v", backend.subjects)
	}
}

func TestServerRoundTripTCPAndUDP(t *testing.T) {
	privB64, pubB64, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	tcpEchoAddr, _, stopTCPEcho := startTCPEchoServer(t)
	defer stopTCPEcho()
	udpEchoAddr, stopUDPEcho := startUDPEchoServer(t)
	defer stopUDPEcho()

	const (
		userUUID      = "11223344-5566-7788-99aa-bbccddeeff00"
		canonicalUUID = "99887766-5544-3322-1100-ffeeddccbbaa"
		shortIDHex    = "0102030405060708"
	)

	for _, useTargetPacket := range []bool{false, true} {
		name := "DialPacket"
		if useTargetPacket {
			name = "DialTargetPacket"
		}
		t.Run(name, func(t *testing.T) {
			baseBackend := &testInboundBackend{}
			var backend inbound.Backend = baseBackend
			var tpBackend *testTargetPacketInboundBackend
			if useTargetPacket {
				tpBackend = &testTargetPacketInboundBackend{testInboundBackend: baseBackend}
				backend = tpBackend
			}

			srv, err := NewServer(ServerConfig{
				PrivateKey:  privB64,
				ShortIDs:    []string{shortIDHex},
				ServerNames: []string{"www.example.com"},
				MaxTimeDiff: 2 * time.Minute,
				Users: []ServerUser{
					{
						ID:   "alice",
						UUID: userUUID,
						Tags: map[string]string{"plan": "pro"},
					},
				},
				UUIDs:   []string{canonicalUUID},
				Backend: backend,
			})
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}

			srvAddr, stopSrv := startTestServer(t, srv)
			defer stopSrv()

			client, err := NewFromConfig(Config{
				Addr:        srvAddr,
				UUID:        userUUID,
				ServerName:  "www.example.com",
				PublicKey:   pubB64,
				ShortID:     shortIDHex,
				Fingerprint: "chrome",
			})
			if err != nil {
				t.Fatalf("NewFromConfig: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// TCP round-trip
			conn, err := client.DialContext(ctx, "tcp", tcpEchoAddr)
			if err != nil {
				t.Fatalf("DialContext tcp: %v", err)
			}
			tcpPayload := []byte("hello-vless-reality-tcp")
			if _, err := conn.Write(tcpPayload); err != nil {
				conn.Close()
				t.Fatalf("conn.Write: %v", err)
			}
			tcpGot := make([]byte, len(tcpPayload))
			if _, err := io.ReadFull(conn, tcpGot); err != nil {
				conn.Close()
				t.Fatalf("io.ReadFull: %v", err)
			}
			_ = conn.Close()
			if !bytes.Equal(tcpGot, tcpPayload) {
				t.Fatalf("TCP echo mismatch: got %q, want %q", tcpGot, tcpPayload)
			}

			// UDP round-trip
			var pd transport.PacketDialer = client
			pc, err := pd.DialPacket(ctx, udpEchoAddr)
			if err != nil {
				t.Fatalf("DialPacket: %v", err)
			}
			udpAddr, err := net.ResolveUDPAddr("udp", udpEchoAddr)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				udpPayload := []byte(fmt.Sprintf("udp-packet-%d", i))
				if _, err := pc.WriteTo(udpPayload, udpAddr); err != nil {
					pc.Close()
					t.Fatalf("WriteTo: %v", err)
				}
				buf := make([]byte, 128)
				n, _, err := pc.ReadFrom(buf)
				if err != nil {
					pc.Close()
					t.Fatalf("ReadFrom: %v", err)
				}
				if !bytes.Equal(buf[:n], udpPayload) {
					pc.Close()
					t.Fatalf("UDP echo mismatch: got %q, want %q", buf[:n], udpPayload)
				}
			}
			_ = pc.Close()

			// Canonical UUID user without explicit ID
			client2, err := NewFromConfig(Config{
				Addr:        srvAddr,
				UUID:        canonicalUUID,
				ServerName:  "www.example.com",
				PublicKey:   pubB64,
				ShortID:     shortIDHex,
				Fingerprint: "firefox",
			})
			if err != nil {
				t.Fatalf("NewFromConfig client2: %v", err)
			}
			conn2, err := client2.DialContext(ctx, "tcp", tcpEchoAddr)
			if err != nil {
				t.Fatalf("DialContext client2: %v", err)
			}
			if _, err := conn2.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			buf2 := make([]byte, 4)
			if _, err := io.ReadFull(conn2, buf2); err != nil {
				t.Fatal(err)
			}
			_ = conn2.Close()

			baseBackend.mu.Lock()
			defer baseBackend.mu.Unlock()
			if len(baseBackend.subjects) != 3 {
				t.Fatalf("expected 3 subjects recorded, got %d", len(baseBackend.subjects))
			}
			if baseBackend.subjects[0].ID != "alice" || baseBackend.subjects[0].Tags["plan"] != "pro" {
				t.Fatalf("unexpected first subject: %+v", baseBackend.subjects[0])
			}
			if baseBackend.subjects[2].ID != canonicalUUID {
				t.Fatalf("expected canonical UUID ID %q, got %q", canonicalUUID, baseBackend.subjects[2].ID)
			}
			if useTargetPacket && (len(tpBackend.targetAddrs) != 1 || tpBackend.targetAddrs[0] != udpEchoAddr) {
				t.Fatalf("expected DialTargetPacket(%q), got %+v", udpEchoAddr, tpBackend.targetAddrs)
			}
		})
	}
}

func TestServerActiveProbingResistanceSplice(t *testing.T) {
	const destBody = "welcome-from-real-dest-site\n"

	destSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Dest-Site", "authentic")
		_, _ = io.WriteString(w, destBody)
	}))
	defer destSrv.Close()
	destAddr := strings.TrimPrefix(destSrv.URL, "https://")
	destCert := destSrv.Certificate()

	privB64, pubB64, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	fixedNow := time.Unix(1750000000, 0)
	backend := &testInboundBackend{}
	srv, err := NewServer(ServerConfig{
		PrivateKey:  privB64,
		ShortIDs:    []string{"01020304"},
		Dest:        destAddr,
		ServerNames: []string{"www.example.com"},
		MaxTimeDiff: 2 * time.Minute,
		UUIDs:       []string{"11223344-5566-7788-99aa-bbccddeeff00"},
		Backend:     backend,
		Now:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	srvAddr, stopSrv := startTestServer(t, srv)
	defer stopSrv()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Invalid ShortID -> spliced to Dest (client rejects Dest's non-HMAC cert)
	badShortClient, err := NewFromConfig(Config{
		Addr:        srvAddr,
		UUID:        "11223344-5566-7788-99aa-bbccddeeff00",
		ServerName:  "www.example.com",
		PublicKey:   pubB64,
		ShortID:     "deadbeef",
		Fingerprint: "chrome",
		Now:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badShortClient.DialContext(ctx, "tcp", "1.1.1.1:80"); err == nil {
		t.Fatal("expected invalid ShortID handshake to fail")
	}

	// 2. Wrong SNI -> spliced to Dest
	badSNIClient, err := NewFromConfig(Config{
		Addr:        srvAddr,
		UUID:        "11223344-5566-7788-99aa-bbccddeeff00",
		ServerName:  "wrong.example.org",
		PublicKey:   pubB64,
		ShortID:     "01020304",
		Fingerprint: "chrome",
		Now:         func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badSNIClient.DialContext(ctx, "tcp", "1.1.1.1:80"); err == nil {
		t.Fatal("expected wrong SNI handshake to fail")
	}

	// 3. Expired MaxTimeDiff -> spliced to Dest
	expiredClient, err := NewFromConfig(Config{
		Addr:        srvAddr,
		UUID:        "11223344-5566-7788-99aa-bbccddeeff00",
		ServerName:  "www.example.com",
		PublicKey:   pubB64,
		ShortID:     "01020304",
		Fingerprint: "chrome",
		Now:         func() time.Time { return fixedNow.Add(-5 * time.Minute) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := expiredClient.DialContext(ctx, "tcp", "1.1.1.1:80"); err == nil {
		t.Fatal("expected expired timestamp handshake to fail")
	}

	// 4. Raw non-REALITY TLS/HTTPS client -> transparent TCP splice returns Dest's exact cert and HTTP body!
	certPool := x509.NewCertPool()
	certPool.AddCert(destCert)
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    certPool,
				ServerName: "127.0.0.1", // httptest cert has SAN 127.0.0.1
			},
		},
	}
	resp, err := httpClient.Get("https://" + srvAddr + "/probe")
	if err != nil {
		t.Fatalf("spliced HTTPS GET failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read spliced body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != destBody || resp.Header.Get("X-Dest-Site") != "authentic" {
		t.Fatalf("unexpected spliced HTTPS response: status=%d header=%q body=%q", resp.StatusCode, resp.Header.Get("X-Dest-Site"), string(body))
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, destCert.Raw) {
		t.Fatal("expected spliced HTTPS connection to present Dest's exact TLS certificate")
	}

	// 5. Plain HTTP probe (non-TLS bytes) -> spliced untouched to Dest
	rawConn, err := net.DialTimeout("tcp", srvAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial raw tcp: %v", err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(rawConn, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write plain HTTP: %v", err)
	}
	httpResp, err := http.ReadResponse(bufio.NewReader(rawConn), nil)
	if err != nil {
		t.Fatalf("read spliced plain HTTP response from HTTPS dest: %v", err)
	}
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request from HTTPS dest on plain HTTP probe, got %d", httpResp.StatusCode)
	}

	if backend.tcpDialCalls.Load() != 0 {
		t.Fatalf("expected 0 backend dial calls for spliced probes, got %d", backend.tcpDialCalls.Load())
	}
}

func TestServerRejectsUnauthorizedUUID(t *testing.T) {
	privB64, pubB64, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	tcpEchoAddr, echoConns, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	backend := &testInboundBackend{}
	srv, err := NewServer(ServerConfig{
		PrivateKey: privB64,
		ShortIDs:   []string{"01020304"},
		UUIDs:      []string{"11223344-5566-7788-99aa-bbccddeeff00"},
		Backend:    backend,
	})
	if err != nil {
		t.Fatal(err)
	}

	srvAddr, stopSrv := startTestServer(t, srv)
	defer stopSrv()

	// Client has valid REALITY credentials (PubKey + ShortID) but unauthorized UUID.
	client, err := NewFromConfig(Config{
		Addr:        srvAddr,
		UUID:        "ffffffff-ffff-ffff-ffff-ffffffffffff",
		ServerName:  "www.example.com",
		PublicKey:   pubB64,
		ShortID:     "01020304",
		Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, err := client.DialContext(ctx, "tcp", tcpEchoAddr)
	if err == nil {
		_, _ = conn.Write([]byte("should-not-pass"))
		var buf [16]byte
		_, readErr := conn.Read(buf[:])
		_ = conn.Close()
		if readErr == nil {
			t.Fatal("expected read error/EOF for unauthorized UUID")
		}
	}

	if backend.tcpDialCalls.Load() != 0 {
		t.Fatalf("expected 0 backend dial calls, got %d", backend.tcpDialCalls.Load())
	}
	if echoConns.Load() != 0 {
		t.Fatalf("expected 0 target connections, got %d", echoConns.Load())
	}
}

func TestServerSSRFGuardBlocksPrivateAndMetadata(t *testing.T) {
	privB64, pubB64, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	guard, err := ssrf.NewGuard(inbound.HardenSSRFPolicy(ssrf.Policy{}, inbound.HardeningOptions{}))
	if err != nil {
		t.Fatalf("ssrf.NewGuard: %v", err)
	}

	tcpEchoAddr, echoConns, stopEcho := startTCPEchoServer(t)
	defer stopEcho()
	udpEchoAddr, stopUDPEcho := startUDPEchoServer(t)
	defer stopUDPEcho()

	const clientUUID = "11223344-5566-7788-99aa-bbccddeeff00"

	for _, serverGuard := range []*ssrf.Guard{nil, guard} {
		name := "BackendGuardOnly"
		if serverGuard != nil {
			name = "ServerAndBackendGuard"
		}
		t.Run(name, func(t *testing.T) {
			backend := &testInboundBackend{guard: guard}
			srv, err := NewServer(ServerConfig{
				PrivateKey: privB64,
				ShortIDs:   []string{"01020304"},
				UUIDs:      []string{clientUUID},
				Backend:    backend,
				Guard:      serverGuard,
			})
			if err != nil {
				t.Fatal(err)
			}

			srvAddr, stopSrv := startTestServer(t, srv)
			defer stopSrv()

			client, err := NewFromConfig(Config{
				Addr:        srvAddr,
				UUID:        clientUUID,
				ServerName:  "www.example.com",
				PublicKey:   pubB64,
				ShortID:     "01020304",
				Fingerprint: "chrome",
			})
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// TCP blocked destinations: loopback and cloud metadata
			for _, target := range []string{tcpEchoAddr, "169.254.169.254:80"} {
				conn, err := client.DialContext(ctx, "tcp", target)
				if err == nil {
					_, _ = conn.Write([]byte("ssrf-probe"))
					var buf [16]byte
					_, readErr := conn.Read(buf[:])
					_ = conn.Close()
					if readErr == nil {
						t.Fatalf("expected SSRF block for TCP target %s", target)
					}
				}
			}

			// UDP blocked destinations: loopback and cloud metadata
			for _, target := range []string{udpEchoAddr, "169.254.169.254:53"} {
				pc, err := client.DialPacket(ctx, target)
				if err == nil {
					_, _ = pc.WriteTo([]byte("ssrf-udp"), &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53})
					var buf [16]byte
					_, _, readErr := pc.ReadFrom(buf[:])
					_ = pc.Close()
					if readErr == nil {
						t.Fatalf("expected SSRF block for UDP target %s", target)
					}
				}
			}

			if echoConns.Load() != 0 {
				t.Fatalf("expected 0 connections to loopback target, got %d", echoConns.Load())
			}

			if serverGuard == nil {
				backend.mu.Lock()
				errs := append([]error(nil), backend.dialErrors...)
				backend.mu.Unlock()
				if len(errs) != 2 {
					t.Fatalf("expected 2 blocked TCP dial errors in backend, got %d", len(errs))
				}
				for i, dErr := range errs {
					if !errors.Is(dErr, ssrf.ErrBlocked) {
						t.Fatalf("backend dial error[%d] = %v, want ssrf.ErrBlocked", i, dErr)
					}
				}
			} else if backend.tcpDialCalls.Load() != 0 || backend.udpDialCalls.Load() != 0 {
				t.Fatalf("expected server Guard to block before backend calls (tcp=%d udp=%d)",
					backend.tcpDialCalls.Load(), backend.udpDialCalls.Load())
			}
		})
	}
}
