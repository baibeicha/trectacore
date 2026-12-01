package httpproxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
)

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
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

func startMockConnectProxy(t *testing.T, expectedAuth string, tlsCfg *tls.Config) string {
	t.Helper()
	var ln net.Listener
	var err error
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect {
					_, _ = client.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
					return
				}
				if expectedAuth != "" && req.Header.Get("Proxy-Authorization") != expectedAuth {
					_, _ = client.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
					return
				}
				upstream, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
				if err != nil {
					_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer upstream.Close()
				_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

				errCh := make(chan error, 2)
				go func() {
					_, e := io.Copy(upstream, br)
					errCh <- e
				}()
				go func() {
					_, e := io.Copy(client, upstream)
					errCh <- e
				}()
				<-errCh
			}(c)
		}
	}()
	return ln.Addr().String()
}

func generateTestTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}, pool
}

func assertEcho(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("got %q, want %q", string(buf), msg)
	}
}

func TestHTTPProxyConnectAndAuth(t *testing.T) {
	echoAddr := startEchoServer(t)

	t.Run("NoAuth", func(t *testing.T) {
		proxyAddr := startMockConnectProxy(t, "", nil)
		d, err := New(Config{Addr: proxyAddr})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := d.DialContext(context.Background(), "tcp", echoAddr)
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn, "hello-http-proxy")
	})

	t.Run("BasicAuth", func(t *testing.T) {
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
		proxyAddr := startMockConnectProxy(t, wantAuth, nil)

		d, err := New(Config{Addr: "http://alice:secret@" + proxyAddr})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := d.DialContext(context.Background(), "tcp", echoAddr)
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn, "hello-basic-auth")

		bad, err := New(Config{Addr: proxyAddr, Username: "alice", Password: "wrong"})
		if err != nil {
			t.Fatal(err)
		}
		if c, err := bad.DialContext(context.Background(), "tcp", echoAddr); err == nil {
			_ = c.Close()
			t.Fatal("expected 407 error for wrong password")
		} else if !strings.Contains(err.Error(), "407") {
			t.Fatalf("expected 407 in error, got %v", err)
		}
	})

	t.Run("BearerAuth", func(t *testing.T) {
		proxyAddr := startMockConnectProxy(t, "Bearer tok-123", nil)
		d, err := New(Config{Addr: proxyAddr, Bearer: "tok-123"})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := d.DialContext(context.Background(), "tcp", echoAddr)
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn, "hello-bearer")
	})

	t.Run("HTTPSProxy", func(t *testing.T) {
		srvTLS, pool := generateTestTLS(t)
		proxyAddr := startMockConnectProxy(t, "", srvTLS)

		d, err := New(Config{
			Addr:      "https://" + proxyAddr,
			TLSConfig: &tls.Config{RootCAs: pool},
		})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := d.DialContext(context.Background(), "tcp", echoAddr)
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer conn.Close()
		assertEcho(t, conn, "hello-https-proxy")
	})

	t.Run("DialOnConnAndRegistry", func(t *testing.T) {
		proxyAddr := startMockConnectProxy(t, "", nil)
		rawConn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		d, err := New(Config{Addr: proxyAddr})
		if err != nil {
			_ = rawConn.Close()
			t.Fatal(err)
		}
		tunneled, err := d.DialOnConn(context.Background(), rawConn, "tcp", echoAddr)
		if err != nil {
			_ = rawConn.Close()
			t.Fatalf("DialOnConn: %v", err)
		}
		defer tunneled.Close()
		assertEcho(t, tunneled, "hello-dial-on-conn")

		if _, err := d.DialContext(context.Background(), "udp", echoAddr); err == nil {
			t.Fatal("expected error for udp network")
		}

		reg := transport.NewRegistry()
		Register(reg)
		built, err := reg.Build(transport.Spec{Type: "http", Addr: proxyAddr})
		if err != nil {
			t.Fatalf("Registry.Build: %v", err)
		}
		c2, err := built.DialContext(context.Background(), "tcp", echoAddr)
		if err != nil {
			t.Fatalf("built.DialContext: %v", err)
		}
		defer c2.Close()
		assertEcho(t, c2, "hello-registry")
	})
}
