package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
	xssh "golang.org/x/crypto/ssh"
)

type mockSSHServer struct {
	ln           net.Listener
	hostSigner   xssh.Signer
	serverConfig *xssh.ServerConfig
	connCount    atomic.Int32
	keepalives   atomic.Int32
	closeOnce    sync.Once
}

func newMockSSHServer(t *testing.T, allowPassword string, allowPubKey xssh.PublicKey) *mockSSHServer {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := xssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	s := &mockSSHServer{hostSigner: hostSigner}
	cfg := &xssh.ServerConfig{
		PasswordCallback: func(_ xssh.ConnMetadata, pass []byte) (*xssh.Permissions, error) {
			if allowPassword != "" && string(pass) == allowPassword {
				return nil, nil
			}
			return nil, fmt.Errorf("bad password")
		},
		PublicKeyCallback: func(_ xssh.ConnMetadata, key xssh.PublicKey) (*xssh.Permissions, error) {
			if allowPubKey != nil && bytes.Equal(key.Marshal(), allowPubKey.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("unknown public key")
		},
	}
	cfg.AddHostKey(hostSigner)
	s.serverConfig = cfg

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s.ln = ln

	go s.serve()
	t.Cleanup(s.Close)
	return s
}

func (s *mockSSHServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *mockSSHServer) Close() {
	s.closeOnce.Do(func() {
		_ = s.ln.Close()
	})
}

func (s *mockSSHServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *mockSSHServer) handleConn(conn net.Conn) {
	s.connCount.Add(1)
	sc, chans, reqs, err := xssh.NewServerConn(conn, s.serverConfig)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer sc.Close()

	go func() {
		for req := range reqs {
			if req.Type == "keepalive@openssh.com" {
				s.keepalives.Add(1)
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	}()

	for newChan := range chans {
		if newChan.ChannelType() != "direct-tcpip" {
			_ = newChan.Reject(xssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		var payload struct {
			DestAddr   string
			DestPort   uint32
			OriginAddr string
			OriginPort uint32
		}
		if err := xssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
			_ = newChan.Reject(xssh.ConnectionFailed, "bad payload")
			continue
		}
		target := net.JoinHostPort(payload.DestAddr, fmt.Sprintf("%d", payload.DestPort))
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			continue
		}
		go xssh.DiscardRequests(chReqs)
		go func(dest string, c xssh.Channel) {
			defer c.Close()
			rc, err := net.DialTimeout("tcp", dest, 3*time.Second)
			if err != nil {
				return
			}
			defer rc.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(rc, c)
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, rc)
			}()
			wg.Wait()
		}(target, ch)
	}
}

func startEchoServer(t *testing.T) string {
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

func generateClientPEM(t *testing.T, passphrase string) (string, xssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	signer, err := xssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("client signer: %v", err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = xssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	} else {
		block, err = xssh.MarshalPrivateKey(priv, "")
	}
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	return string(pem.EncodeToMemory(block)), signer.PublicKey()
}

func TestSSHKeyAuthAndMultiplexing(t *testing.T) {
	privPEM, pubKey := generateClientPEM(t, "")
	srv := newMockSSHServer(t, "", pubKey)
	echoAddr := startEchoServer(t)

	fp := xssh.FingerprintSHA256(srv.hostSigner.PublicKey())
	d, err := New(Config{
		Addr:       srv.Addr(),
		Username:   "alice",
		PrivateKey: privPEM,
		KnownHosts: fp,
		Timeout:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.Close()

	const streams = 8
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i := range streams {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			conn, err := d.DialContext(context.Background(), "tcp", echoAddr)
			if err != nil {
				errs <- fmt.Errorf("stream %d dial: %w", id, err)
				return
			}
			defer conn.Close()
			msg := fmt.Sprintf("hello-%d", id)
			if _, err := conn.Write([]byte(msg)); err != nil {
				errs <- fmt.Errorf("stream %d write: %w", id, err)
				return
			}
			buf := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, buf); err != nil {
				errs <- fmt.Errorf("stream %d read: %w", id, err)
				return
			}
			if string(buf) != msg {
				errs <- fmt.Errorf("stream %d got %q, want %q", id, buf, msg)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if got := srv.connCount.Load(); got != 1 {
		t.Fatalf("expected 1 multiplexed SSH connection, got %d", got)
	}
}

func TestSSHPasswordAuthEncryptedKeyAndKnownHosts(t *testing.T) {
	srv := newMockSSHServer(t, "s3cr3t", nil)
	echoAddr := startEchoServer(t)

	// AuthorizedKey line format in KnownHosts
	authLine := string(xssh.MarshalAuthorizedKey(srv.hostSigner.PublicKey()))

	reg := transport.NewRegistry()
	Register(reg)

	dialer, err := reg.Build(transport.Spec{
		Type:       "ssh",
		Addr:       srv.Addr(),
		Username:   "bob",
		Password:   "s3cr3t",
		KnownHosts: authLine,
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	defer dialer.(io.Closer).Close()

	c, err := dialer.DialContext(context.Background(), "tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo failed: %q, %v", buf, err)
	}

	// Wrong known_hosts fingerprint must fail.
	badDialer, err := New(Config{
		Addr:       srv.Addr(),
		Username:   "bob",
		Password:   "s3cr3t",
		KnownHosts: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	})
	if err != nil {
		t.Fatalf("New badDialer: %v", err)
	}
	defer badDialer.Close()
	if _, err := badDialer.DialContext(context.Background(), "tcp", echoAddr); err == nil {
		t.Fatal("expected host key mismatch error, got nil")
	}

	// Encrypted private key with passphrase.
	encPEM, encPub := generateClientPEM(t, "passphrase123")
	srv2 := newMockSSHServer(t, "", encPub)
	encDialer, err := New(Config{
		Addr:               srv2.Addr(),
		Username:           "carol",
		PrivateKey:         encPEM,
		Passphrase:         "passphrase123",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("New encrypted key: %v", err)
	}
	defer encDialer.Close()
	c2, err := encDialer.DialContext(context.Background(), "tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialContext encrypted key: %v", err)
	}
	_ = c2.Close()
}

func TestSSHKeepAliveBaseDialerAndDialOnConn(t *testing.T) {
	srv := newMockSSHServer(t, "pw", nil)
	echoAddr := startEchoServer(t)

	var baseCalled atomic.Int32
	base := dialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		baseCalled.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})

	d, err := New(Config{
		Addr:               srv.Addr(),
		Username:           "dave",
		Password:           "pw",
		InsecureSkipVerify: true,
		KeepAlive:          40 * time.Millisecond,
		BaseDialer:         base,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	c, err := d.DialContext(context.Background(), "tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = c.Close()

	if baseCalled.Load() != 1 {
		t.Fatalf("expected BaseDialer called once, got %d", baseCalled.Load())
	}

	// Wait for at least one keepalive.
	deadline := time.Now().Add(1 * time.Second)
	for srv.keepalives.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if srv.keepalives.Load() == 0 {
		t.Fatal("expected keepalive requests to be received by server")
	}

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", echoAddr); err == nil {
		t.Fatal("expected error after Close")
	}

	// DialOnConn test.
	d2, err := New(Config{
		Addr:               srv.Addr(),
		Username:           "dave",
		Password:           "pw",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("New d2: %v", err)
	}
	defer d2.Close()

	raw, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	oc, err := d2.DialOnConn(context.Background(), raw, "tcp", echoAddr)
	if err != nil {
		t.Fatalf("DialOnConn: %v", err)
	}
	defer oc.Close()
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, 0xdeadbeef)
	_, _ = oc.Write(payload)
	got := make([]byte, 4)
	if _, err := io.ReadFull(oc, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("DialOnConn echo mismatch: %x vs %x, err=%v", got, payload, err)
	}
}

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}
