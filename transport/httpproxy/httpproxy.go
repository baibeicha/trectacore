// Package httpproxy implements an outbound HTTP/HTTPS CONNECT proxy transport.Dialer
// with Basic/Bearer authentication, optional TLS, and DialOnConn chaining support.
package httpproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
)

const defaultTimeout = 10 * time.Second

// Config configures an HTTP/HTTPS CONNECT proxy dialer.
type Config struct {
	Addr      string
	Username  string
	Password  string
	Bearer    string
	UseTLS    bool
	TLSConfig *tls.Config
	LocalAddr string
	Timeout   time.Duration
	Guard     *ssrf.Guard
	Dialer    transport.Dialer
}

// Dialer establishes outbound TCP connections through an HTTP/HTTPS CONNECT proxy.
type Dialer struct {
	proxyAddr  string
	serverName string
	authHeader string
	useTLS     bool
	tlsConfig  *tls.Config
	timeout    time.Duration
	baseDialer transport.Dialer
}

// New creates an HTTP/HTTPS proxy Dialer from cfg.
func New(cfg Config) (*Dialer, error) {
	rawAddr := strings.TrimSpace(cfg.Addr)
	if rawAddr == "" {
		return nil, errors.New("httpproxy: empty proxy address")
	}

	useTLS := cfg.UseTLS || cfg.TLSConfig != nil
	username := cfg.Username
	password := cfg.Password
	proxyAddr := rawAddr

	if strings.Contains(rawAddr, "://") {
		u, err := url.Parse(rawAddr)
		if err != nil {
			return nil, fmt.Errorf("httpproxy: invalid proxy url %q: %w", rawAddr, err)
		}
		switch strings.ToLower(u.Scheme) {
		case "http":
		case "https":
			useTLS = true
		default:
			return nil, fmt.Errorf("httpproxy: unsupported scheme %q", u.Scheme)
		}
		if u.User != nil {
			if username == "" {
				username = u.User.Username()
			}
			if password == "" {
				if p, ok := u.User.Password(); ok {
					password = p
				}
			}
		}
		defaultPort := "80"
		if useTLS {
			defaultPort = "443"
		}
		proxyAddr = ensurePort(u.Host, defaultPort)
	} else {
		defaultPort := "8080"
		if useTLS {
			defaultPort = "443"
		}
		proxyAddr = ensurePort(proxyAddr, defaultPort)
	}

	host, _, err := net.SplitHostPort(proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("httpproxy: invalid proxy address %q: %w", proxyAddr, err)
	}

	var authHeader string
	switch {
	case strings.TrimSpace(cfg.Bearer) != "":
		authHeader = "Bearer " + strings.TrimSpace(cfg.Bearer)
	case username != "" || password != "":
		token := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		authHeader = "Basic " + token
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	baseDialer := cfg.Dialer
	if baseDialer == nil {
		dd, err := transport.NewDirectDialer(transport.Spec{
			LocalAddr: cfg.LocalAddr,
			Timeout:   timeout,
			Guard:     cfg.Guard,
		})
		if err != nil {
			return nil, err
		}
		baseDialer = dd
	}

	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
	}

	return &Dialer{
		proxyAddr:  proxyAddr,
		serverName: host,
		authHeader: authHeader,
		useTLS:     useTLS,
		tlsConfig:  tlsCfg,
		timeout:    timeout,
		baseDialer: baseDialer,
	}, nil
}

// NewFromSpec constructs an HTTP/HTTPS proxy Dialer from a transport.Spec.
func NewFromSpec(spec transport.Spec) (*Dialer, error) {
	useTLS := spec.TLS || strings.EqualFold(strings.TrimSpace(spec.Type), "https")
	var tlsCfg *tls.Config
	if useTLS && (spec.ServerName != "" || spec.InsecureSkipVerify) {
		tlsCfg = &tls.Config{
			ServerName:         spec.ServerName,
			InsecureSkipVerify: spec.InsecureSkipVerify,
		}
	}
	baseDialer := spec.BaseDialer
	if baseDialer == nil && (spec.Resolver != nil || spec.Control != nil || spec.PacketControl != nil) {
		d, err := transport.NewDirectDialer(spec)
		if err != nil {
			return nil, err
		}
		baseDialer = d
	}
	return New(Config{
		Addr:      spec.Addr,
		Username:  spec.Username,
		Password:  spec.Password,
		Bearer:    spec.Bearer,
		UseTLS:    useTLS,
		TLSConfig: tlsCfg,
		LocalAddr: spec.LocalAddr,
		Timeout:   spec.Timeout,
		Guard:     spec.Guard,
		Dialer:    baseDialer,
	})
}

// Register registers "http" and "https" proxy factories on reg.
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	reg.Register("http", func(spec transport.Spec) (transport.Dialer, error) {
		return NewFromSpec(spec)
	})
	reg.Register("https", func(spec transport.Spec) (transport.Dialer, error) {
		spec.Type = "https"
		return NewFromSpec(spec)
	})
}

// DialContext connects to the configured proxy and tunnels to addr via HTTP CONNECT.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := validateTCPNetwork(network); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && d.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}

	conn, err := d.baseDialer.DialContext(ctx, "tcp", d.proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("httpproxy: dial proxy %s: %w", d.proxyAddr, err)
	}

	tunneled, err := d.DialOnConn(ctx, conn, network, addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tunneled, nil
}

// DialOnConn upgrades an existing connection to the proxy (including optional TLS)
// and issues an HTTP CONNECT request to tunnel to addr.
func (d *Dialer) DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("httpproxy: nil connection")
	}
	if err := validateTCPNetwork(network); err != nil {
		return nil, err
	}
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("httpproxy: empty target address")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if d.useTLS {
		var tlsCfg *tls.Config
		if d.tlsConfig != nil {
			tlsCfg = d.tlsConfig.Clone()
		} else {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = d.serverName
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if deadline, ok := ctx.Deadline(); ok {
			_ = tlsConn.SetDeadline(deadline)
		}
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("httpproxy: tls handshake: %w", err)
		}
		conn = tlsConn
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	req := &http.Request{
		Method:     http.MethodConnect,
		URL:        &url.URL{Opaque: addr},
		Host:       addr,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
	}
	if d.authHeader != "" {
		req.Header.Set("Proxy-Authorization", d.authHeader)
	}

	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("httpproxy: write CONNECT: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("httpproxy: read CONNECT response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("httpproxy: CONNECT %s failed: %s", addr, resp.Status)
	}

	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: io.MultiReader(br, conn)}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func validateTCPNetwork(network string) error {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "tcp", "tcp4", "tcp6":
		return nil
	default:
		return fmt.Errorf("httpproxy: unsupported network %q", network)
	}
}

func ensurePort(hostPort, defaultPort string) string {
	if _, _, err := net.SplitHostPort(hostPort); err == nil {
		return hostPort
	}
	return net.JoinHostPort(strings.Trim(hostPort, "[]"), defaultPort)
}
