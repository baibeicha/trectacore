package trectacore_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/baibeicha/trectacore"
	"github.com/baibeicha/trectacore/pipeline"
)

func startTCPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen echo: %v", err)
	}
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
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startUDPEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket echo: %v", err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func TestEngineSubjectStats_TrackedConnAndPacketConn(t *testing.T) {
	tcpAddr, stopTCP := startTCPEchoServer(t)
	defer stopTCP()
	udpAddr, stopUDP := startUDPEchoServer(t)
	defer stopUDP()

	cfg := trectacore.DefaultConfig()
	cfg.DefaultOutbound = "direct"
	cfg.Outbounds = []trectacore.OutboundConfig{{Name: "direct", Type: "direct"}}
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Shutdown(context.Background())

	subjTCP := pipeline.Subject{ID: "sub-tcp"}
	conn, err := eng.DialTarget(context.Background(), subjTCP, "tcp", tcpAddr)
	if err != nil {
		t.Fatalf("DialTarget: %v", err)
	}

	if st := eng.SubjectStats()["sub-tcp"]; st.Requests != 1 || st.Active != 1 {
		t.Fatalf("mid-conn TCP SubjectStats = %+v, want Requests=1 Active=1", st)
	}

	payload := []byte("hello-tcp-12")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	_ = conn.Close()

	if st := eng.SubjectStats()["sub-tcp"]; st.Requests != 1 || st.Active != 0 || st.BytesOut != int64(len(payload)) || st.BytesIn != int64(len(payload)) {
		t.Fatalf("closed TCP SubjectStats = %+v, want Requests=1 Active=0 BytesIn=%d BytesOut=%d", st, len(payload), len(payload))
	}

	// Test trackedPacketConn via DialTargetPacket.
	subjUDP := pipeline.Subject{ID: "sub-udp"}
	pc, err := eng.DialTargetPacket(context.Background(), subjUDP, udpAddr)
	if err != nil {
		t.Fatalf("DialTargetPacket: %v", err)
	}
	if st := eng.SubjectStats()["sub-udp"]; st.Requests != 1 || st.Active != 1 {
		t.Fatalf("mid-conn UDP SubjectStats = %+v, want Requests=1 Active=1", st)
	}

	udpPayload := []byte("udp-ping")
	raddr, _ := net.ResolveUDPAddr("udp", udpAddr)
	if _, err := pc.WriteTo(udpPayload, raddr); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	ubuf := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(ubuf)
	if err != nil || n != len(udpPayload) {
		t.Fatalf("ReadFrom: n=%d err=%v", n, err)
	}
	_ = pc.Close()

	if st := eng.SubjectStats()["sub-udp"]; st.Requests != 1 || st.Active != 0 || st.BytesOut != int64(len(udpPayload)) || st.BytesIn != int64(len(udpPayload)) {
		t.Fatalf("closed UDP SubjectStats = %+v, want Requests=1 Active=0 BytesIn=%d BytesOut=%d", st, len(udpPayload), len(udpPayload))
	}
}

func TestEngineUpdateUsers_HotReloadAndRevokeAndConnectStats(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	cfg := trectacore.DefaultConfig()
	cfg.DefaultOutbound = "direct"
	cfg.Outbounds = []trectacore.OutboundConfig{{Name: "direct", Type: "direct"}}
	cfg.SSRF.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Listeners = []trectacore.ListenerConfig{
		{
			Name:   "main-mixed",
			Type:   "mixed",
			Listen: "127.0.0.1:0",
			Auth: &trectacore.ListenerAuthConfig{
				Required: true,
				Mode:     "basic",
				Users: []trectacore.ListenerUserConfig{
					{ID: "u1", Username: "alice", Password: "p1"},
					{ID: "u2", Username: "bob", Password: "p2"},
				},
			},
		},
	}

	eng, err := trectacore.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer eng.Shutdown(context.Background())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		_ = eng.ServeListener(cfg.Listeners[0], ln)
	}()

	dialConnect := func(user, pass string) (net.Conn, int) {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", echoAddr, echoAddr, auth)
		if _, err := io.WriteString(c, req); err != nil {
			_ = c.Close()
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = c.Close()
			t.Fatalf("ReadResponse: %v", err)
		}
		_ = resp.Body.Close()
		return c, resp.StatusCode
	}

	// Wait briefly for ServeListener to register active listener.
	var c1 net.Conn
	var code int
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var derr error
		c1, derr = net.DialTimeout("tcp", ln.Addr().String(), 200*time.Millisecond)
		if derr == nil {
			_ = c1.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	c1, code = dialConnect("alice", "p1")
	if code != http.StatusOK {
		t.Fatalf("u1 CONNECT status = %d, want 200", code)
	}
	defer c1.Close()

	c2, code := dialConnect("bob", "p2")
	if code != http.StatusOK {
		t.Fatalf("u2 CONNECT status = %d, want 200", code)
	}
	defer c2.Close()

	// Verify both tunnels work.
	if _, err := io.WriteString(c1, "ping1"); err != nil {
		t.Fatalf("write c1: %v", err)
	}
	b1 := make([]byte, 5)
	if _, err := io.ReadFull(c1, b1); err != nil || string(b1) != "ping1" {
		t.Fatalf("read c1 = %q, err=%v", b1, err)
	}

	// Hot reload: replace alice with charlie, keep bob, and revoke u1.
	if err := eng.UpdateUsers([]trectacore.ListenerConfig{
		{
			Name: "main-mixed",
			Type: "mixed",
			Auth: &trectacore.ListenerAuthConfig{
				Required: true,
				Mode:     "basic",
				Users: []trectacore.ListenerUserConfig{
					{ID: "u2", Username: "bob", Password: "p2"},
					{ID: "u3", Username: "charlie", Password: "p3"},
				},
			},
		},
	}, []string{"u1"}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}

	// u1's active tunnel must be closed immediately.
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	var tmp [1]byte
	if _, err := c1.Read(tmp[:]); err == nil {
		t.Fatal("expected u1 tunnel to be closed after UpdateUsers revokeIDs")
	}

	// u2's existing tunnel must remain alive!
	if _, err := io.WriteString(c2, "ping2"); err != nil {
		t.Fatalf("write c2 after u1 revoke: %v", err)
	}
	b2 := make([]byte, 5)
	if _, err := io.ReadFull(c2, b2); err != nil || string(b2) != "ping2" {
		t.Fatalf("read c2 = %q, err=%v", b2, err)
	}
	_ = c2.Close()

	// Old u1 credentials must be rejected for new connections.
	c1New, code := dialConnect("alice", "p1")
	_ = c1New.Close()
	if code != http.StatusProxyAuthRequired {
		t.Fatalf("old u1 CONNECT status = %d, want 407", code)
	}

	// New u3 credentials must succeed (also test matching by unique Type when Name is empty).
	if err := eng.UpdateUsers([]trectacore.ListenerConfig{
		{
			Type: "mixed",
			Auth: &trectacore.ListenerAuthConfig{
				Required: true,
				Mode:     "basic",
				Users: []trectacore.ListenerUserConfig{
					{ID: "u3", Username: "charlie", Password: "p3"},
				},
			},
		},
	}, nil); err != nil {
		t.Fatalf("UpdateUsers by unique Type: %v", err)
	}

	c3, code := dialConnect("charlie", "p3")
	if code != http.StatusOK {
		t.Fatalf("u3 CONNECT status = %d, want 200", code)
	}
	if _, err := io.WriteString(c3, "hello3"); err != nil {
		t.Fatalf("write c3: %v", err)
	}
	b3 := make([]byte, 6)
	if _, err := io.ReadFull(c3, b3); err != nil || string(b3) != "hello3" {
		t.Fatalf("read c3 = %q, err=%v", b3, err)
	}
	_ = c3.Close()

	// Wait briefly for handleConnect defer to record BytesIn/BytesOut and Active=0.
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		st := eng.SubjectStats()["u3"]
		if st.Active == 0 && st.BytesIn == 6 && st.BytesOut == 6 && st.Requests == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st3 := eng.SubjectStats()["u3"]
	if st3.Requests != 1 || st3.Active != 0 || st3.BytesIn != 6 || st3.BytesOut != 6 {
		t.Fatalf("u3 SubjectStats = %+v, want Requests=1 Active=0 BytesIn=6 BytesOut=6", st3)
	}

	// Concurrent -race test with UpdateUsers + SubjectStats + DialTarget.
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			subj := pipeline.Subject{ID: fmt.Sprintf("race-%d", id)}
			for i := 0; i < 10; i++ {
				conn, err := eng.DialTarget(context.Background(), subj, "tcp", echoAddr)
				if err == nil {
					_, _ = conn.Write([]byte("x"))
					var one [1]byte
					_, _ = io.ReadFull(conn, one[:])
					_ = conn.Close()
				}
				_ = eng.SubjectStats()
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = eng.UpdateUsers([]trectacore.ListenerConfig{
				{
					Name: "main-mixed",
					Type: "mixed",
					Auth: &trectacore.ListenerAuthConfig{
						Required: true,
						Mode:     "basic",
						Users: []trectacore.ListenerUserConfig{
							{ID: "u3", Username: "charlie", Password: "p3"},
						},
					},
				},
			}, nil)
		}
	}()
	wg.Wait()
}
