// Package ssh implements an outbound SSH tunnel transport.Dialer with
// multiplexed *ssh.Client session reuse, singleflight reconnection, periodic
// keepalives, key/password authentication, and known-hosts verification.
package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
	xssh "golang.org/x/crypto/ssh"
)

const (
	defaultPort    = "22"
	defaultTimeout = 10 * time.Second
)

// Config configures an SSH tunnel Dialer.
type Config struct {
	Addr               string
	Username           string
	Password           string
	PrivateKey         string
	Passphrase         string
	KnownHosts         string
	InsecureSkipVerify bool
	Timeout            time.Duration
	KeepAlive          time.Duration
	LocalAddr          string
	Guard              *ssrf.Guard
	Control            func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
	BaseDialer         transport.Dialer
}

type dialCall struct {
	done   chan struct{}
	client *xssh.Client
	err    error
}

// Dialer establishes outbound TCP connections tunneled through an SSH server,
// multiplexing streams over a shared *ssh.Client with singleflight reconnect.
type Dialer struct {
	addr         string
	timeout      time.Duration
	keepAlive    time.Duration
	baseDialer   transport.Dialer
	clientConfig *xssh.ClientConfig

	mu              sync.Mutex
	client          *xssh.Client
	cancelKeepAlive context.CancelFunc
	inflight        *dialCall
	closed          bool
}

// New creates an SSH Dialer from cfg.
func New(cfg Config) (*Dialer, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		return nil, errors.New("ssh: empty server address")
	}
	addr = ensurePort(addr, defaultPort)
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("ssh: invalid server address %q: %w", addr, err)
	}

	username := strings.TrimSpace(cfg.Username)
	if username == "" {
		return nil, errors.New("ssh: empty username")
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	authMethods, err := buildAuthMethods(cfg.PrivateKey, cfg.Passphrase, cfg.Password)
	if err != nil {
		return nil, err
	}

	hostKeyCallback, err := buildHostKeyCallback(cfg.KnownHosts, cfg.InsecureSkipVerify)
	if err != nil {
		return nil, err
	}

	baseDialer := cfg.BaseDialer
	if baseDialer == nil {
		dd, err := transport.NewDirectDialer(transport.Spec{
			LocalAddr: cfg.LocalAddr,
			Timeout:   timeout,
			Guard:     cfg.Guard,
			Control:   cfg.Control,
			Resolver:  cfg.Resolver,
		})
		if err != nil {
			return nil, err
		}
		baseDialer = dd
	}

	clientConfig := &xssh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}

	return &Dialer{
		addr:         addr,
		timeout:      timeout,
		keepAlive:    cfg.KeepAlive,
		baseDialer:   baseDialer,
		clientConfig: clientConfig,
	}, nil
}

// NewFromSpec constructs an SSH Dialer from a transport.Spec.
func NewFromSpec(spec transport.Spec) (*Dialer, error) {
	knownHosts := strings.TrimSpace(spec.KnownHosts)
	if knownHosts == "" {
		knownHosts = strings.TrimSpace(spec.Fingerprint)
	}
	return New(Config{
		Addr:               spec.Addr,
		Username:           spec.Username,
		Password:           spec.Password,
		PrivateKey:         spec.PrivateKey,
		Passphrase:         spec.Passphrase,
		KnownHosts:         knownHosts,
		InsecureSkipVerify: spec.InsecureSkipVerify,
		Timeout:            spec.Timeout,
		KeepAlive:          spec.KeepAlive,
		LocalAddr:          spec.LocalAddr,
		Guard:              spec.Guard,
		Control:            spec.Control,
		Resolver:           spec.Resolver,
		BaseDialer:         spec.BaseDialer,
	})
}

// Register registers the "ssh" transport factory on reg.
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	reg.Register("ssh", func(spec transport.Spec) (transport.Dialer, error) {
		return NewFromSpec(spec)
	})
}

// DialContext opens a tunneled TCP connection to addr through the SSH server,
// reusing the multiplexed *ssh.Client session and reconnecting if needed.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateNetwork(network); err != nil {
		return nil, err
	}

	client, reused, err := d.getClient(ctx)
	if err != nil {
		return nil, err
	}

	conn, err := client.DialContext(ctx, network, addr)
	if err == nil {
		return conn, nil
	}

	// If the cached SSH session died, invalidate it and retry once.
	if reused && ctx.Err() == nil {
		d.invalidateClient(client)
		client, _, retryErr := d.getClient(ctx)
		if retryErr != nil {
			return nil, err
		}
		if retryConn, retryDialErr := client.DialContext(ctx, network, addr); retryDialErr == nil {
			return retryConn, nil
		} else {
			return nil, retryDialErr
		}
	}

	return nil, err
}

// DialOnConn establishes a one-shot SSH session over an existing net.Conn and
// opens a direct-tcpip channel to addr. Closing the returned net.Conn closes
// the underlying SSH client.
func (d *Dialer) DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("ssh: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateNetwork(network); err != nil {
		return nil, err
	}

	client, err := d.handshakeConn(ctx, conn)
	if err != nil {
		return nil, err
	}

	stream, err := client.DialContext(ctx, network, addr)
	if err != nil {
		_ = client.Close()
		return nil, err
	}

	return &clientOwnedConn{Conn: stream, client: client}, nil
}

// Close closes the active multiplexed SSH client and stops keepalives.
func (d *Dialer) Close() error {
	d.mu.Lock()
	d.closed = true
	cancel := d.cancelKeepAlive
	d.cancelKeepAlive = nil
	client := d.client
	d.client = nil
	d.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if client != nil {
		return client.Close()
	}
	return nil
}

func (d *Dialer) getClient(ctx context.Context) (*xssh.Client, bool, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, false, errors.New("ssh: dialer closed")
	}
	if d.client != nil {
		c := d.client
		d.mu.Unlock()
		return c, true, nil
	}
	if d.inflight != nil {
		call := d.inflight
		d.mu.Unlock()
		select {
		case <-call.done:
			return call.client, false, call.err
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}

	call := &dialCall{done: make(chan struct{})}
	d.inflight = call
	d.mu.Unlock()

	client, err := d.connect(ctx)

	d.mu.Lock()
	if d.inflight == call {
		d.inflight = nil
	}
	if err == nil && d.closed {
		d.mu.Unlock()
		_ = client.Close()
		call.err = errors.New("ssh: dialer closed")
		close(call.done)
		return nil, false, call.err
	}
	if err == nil {
		d.client = client
		d.startClientLoopsLocked(client)
	}
	d.mu.Unlock()

	call.client = client
	call.err = err
	close(call.done)
	return client, false, err
}

func (d *Dialer) connect(ctx context.Context) (*xssh.Client, error) {
	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && d.timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}

	rawConn, err := d.baseDialer.DialContext(dialCtx, "tcp", d.addr)
	if err != nil {
		return nil, fmt.Errorf("ssh: dial %s: %w", d.addr, err)
	}

	client, err := d.handshakeConn(dialCtx, rawConn)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return client, nil
}

func (d *Dialer) handshakeConn(ctx context.Context, conn net.Conn) (*xssh.Client, error) {
	type hsResult struct {
		c     xssh.Conn
		chans <-chan xssh.NewChannel
		reqs  <-chan *xssh.Request
		err   error
	}

	done := make(chan hsResult, 1)
	go func() {
		c, chans, reqs, err := xssh.NewClientConn(conn, d.addr, d.clientConfig)
		done <- hsResult{c: c, chans: chans, reqs: reqs, err: err}
	}()

	select {
	case res := <-done:
		if res.err != nil {
			return nil, fmt.Errorf("ssh: handshake %s: %w", d.addr, res.err)
		}
		return xssh.NewClient(res.c, res.chans, res.reqs), nil
	case <-ctx.Done():
		_ = conn.Close()
		<-done
		return nil, ctx.Err()
	}
}

func (d *Dialer) startClientLoopsLocked(client *xssh.Client) {
	if d.cancelKeepAlive != nil {
		d.cancelKeepAlive()
		d.cancelKeepAlive = nil
	}

	loopCtx, cancel := context.WithCancel(context.Background())
	d.cancelKeepAlive = cancel

	// Watch for unexpected connection termination.
	go func() {
		_ = client.Wait()
		d.invalidateClient(client)
	}()

	if d.keepAlive > 0 {
		interval := d.keepAlive
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-loopCtx.Done():
					return
				case <-ticker.C:
					if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
						_ = client.Close()
						d.invalidateClient(client)
						return
					}
				}
			}
		}()
	}
}

func (d *Dialer) invalidateClient(target *xssh.Client) {
	if target == nil {
		return
	}
	d.mu.Lock()
	var cancel context.CancelFunc
	shouldClose := false
	if d.client == target {
		d.client = nil
		cancel = d.cancelKeepAlive
		d.cancelKeepAlive = nil
		shouldClose = true
	}
	d.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if shouldClose {
		_ = target.Close()
	}
}

type clientOwnedConn struct {
	net.Conn
	client *xssh.Client
	once   sync.Once
}

func (c *clientOwnedConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		if c.client != nil {
			_ = c.client.Close()
		}
	})
	return err
}

func buildAuthMethods(privateKey, passphrase, password string) ([]xssh.AuthMethod, error) {
	var methods []xssh.AuthMethod

	keyStr := strings.TrimSpace(privateKey)
	if keyStr != "" {
		keyBytes := []byte(keyStr)
		if !strings.Contains(keyStr, "-----BEGIN") {
			if fileBytes, err := os.ReadFile(keyStr); err == nil {
				keyBytes = fileBytes
			}
		}

		var signer xssh.Signer
		var err error
		if passphrase != "" {
			signer, err = xssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(passphrase))
		} else {
			signer, err = xssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("ssh: parse private key: %w", err)
		}
		methods = append(methods, xssh.PublicKeys(signer))
	}

	if password != "" {
		methods = append(methods, xssh.Password(password))
	}

	if len(methods) == 0 {
		return nil, errors.New("ssh: no authentication method configured (private_key or password required)")
	}
	return methods, nil
}

func buildHostKeyCallback(knownHosts string, insecureSkipVerify bool) (xssh.HostKeyCallback, error) {
	if insecureSkipVerify {
		return xssh.InsecureIgnoreHostKey(), nil
	}

	kh := strings.TrimSpace(knownHosts)
	if kh == "" {
		return nil, errors.New("ssh: known_hosts or insecure_skip_verify required for host key verification")
	}

	// Support SHA-256 fingerprint directly (e.g. "SHA256:...").
	if strings.HasPrefix(kh, "SHA256:") || strings.HasPrefix(kh, "sha256:") {
		expected := "SHA256:" + strings.TrimPrefix(strings.TrimPrefix(kh, "SHA256:"), "sha256:")
		return func(_ string, _ net.Addr, key xssh.PublicKey) error {
			actual := xssh.FingerprintSHA256(key)
			if actual != expected {
				return fmt.Errorf("ssh: host key fingerprint mismatch: got %s, want %s", actual, expected)
			}
			return nil
		}, nil
	}

	// Support file path if not inline key data.
	data := []byte(kh)
	if !strings.Contains(kh, " ") && !strings.Contains(kh, "\n") {
		if fileBytes, err := os.ReadFile(kh); err == nil {
			data = fileBytes
		}
	}

	var allowed []xssh.PublicKey
	rest := data
	for len(bytes.TrimSpace(rest)) > 0 {
		pub, _, _, next, err := xssh.ParseAuthorizedKey(rest)
		if err != nil {
			// Also try known_hosts format "<host> <keytype> <base64>..." by stripping host field.
			lineEnd := bytes.IndexByte(rest, '\n')
			var line []byte
			if lineEnd >= 0 {
				line = rest[:lineEnd]
				rest = rest[lineEnd+1:]
			} else {
				line = rest
				rest = nil
			}
			line = bytes.TrimSpace(line)
			if len(line) == 0 || line[0] == '#' {
				continue
			}
			parts := bytes.Fields(line)
			if len(parts) >= 3 {
				if pub2, _, _, _, err2 := xssh.ParseAuthorizedKey(bytes.Join(parts[1:], []byte(" "))); err2 == nil {
					allowed = append(allowed, pub2)
					continue
				}
			}
			return nil, fmt.Errorf("ssh: parse known_hosts entry: %w", err)
		}
		allowed = append(allowed, pub)
		rest = next
	}

	if len(allowed) == 0 {
		return nil, errors.New("ssh: no valid host keys found in known_hosts")
	}

	return func(_ string, _ net.Addr, key xssh.PublicKey) error {
		keyBytes := key.Marshal()
		for _, a := range allowed {
			if bytes.Equal(keyBytes, a.Marshal()) {
				return nil
			}
		}
		return fmt.Errorf("ssh: host key verification failed for %s", xssh.FingerprintSHA256(key))
	}, nil
}

func validateNetwork(network string) error {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp", "tcp4", "tcp6":
		return nil
	default:
		return fmt.Errorf("ssh: unsupported network %q (only tcp is supported)", network)
	}
}

func ensurePort(addr, defaultPort string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	trimmed := strings.Trim(addr, "[]")
	return net.JoinHostPort(trimmed, defaultPort)
}
