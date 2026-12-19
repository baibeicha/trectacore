// Package inbound implements the one-port protocol multiplexer (Mixed) and
// proxy protocol handlers (HTTP/1.x, H2C, SOCKS4/4a, SOCKS5) for trectacore.
package inbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/baibeicha/trectacore/pipeline"
)

var (
	// ErrUnsupportedProtocol is returned when an incoming connection does not
	// match any supported proxy or HTTP protocol.
	ErrUnsupportedProtocol = errors.New("inbound: unsupported protocol")

	// ErrNilBackend is returned when Mixed is started without a Backend.
	ErrNilBackend = errors.New("inbound: nil backend")
)

var h2Preface = []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

var httpMethodPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("TRACE "),
	[]byte("CONNECT "),
}

// Backend handles decoded inbound HTTP requests and outbound TCP/UDP dials.
type Backend interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request)
	DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}

// PacketTargetResolver optionally resolves and validates a SOCKS5 UDP datagram
// target against routing, policy, SSRF guard, and SplitResolver before forwarding.
type PacketTargetResolver interface {
	ResolvePacketTarget(ctx context.Context, subj pipeline.Subject, host string, port uint16) (*net.UDPAddr, error)
}

// PeekConn wraps a net.Conn with a *bufio.Reader so initial bytes can be
// inspected via Peek without consuming them, and subsequent Read calls drain
// the buffered bytes first.
type PeekConn struct {
	net.Conn
	r *bufio.Reader
}

// NewPeekConn wraps conn in a PeekConn. If conn is already a *PeekConn, it is
// returned as-is.
func NewPeekConn(conn net.Conn) *PeekConn {
	if pc, ok := conn.(*PeekConn); ok {
		return pc
	}
	return &PeekConn{
		Conn: conn,
		r:    bufio.NewReader(conn),
	}
}

// Peek returns the next n bytes without advancing the reader.
func (c *PeekConn) Peek(n int) ([]byte, error) {
	return c.r.Peek(n)
}

// Read reads data from the buffered reader, draining any peeked bytes first.
func (c *PeekConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// CloseWrite forwards TCP half-close to the underlying connection when supported.
func (c *PeekConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// DrainBuffered writes any bytes currently buffered in the internal reader to
// dst without reading further from the underlying connection.
func (c *PeekConn) DrainBuffered(dst io.Writer) (int64, error) {
	if c == nil || c.r == nil {
		return 0, nil
	}
	buffered := c.r.Buffered()
	if buffered <= 0 {
		return 0, nil
	}
	b, err := c.r.Peek(buffered)
	if len(b) == 0 {
		return 0, err
	}
	var total int64
	for len(b) > 0 {
		nw, werr := dst.Write(b)
		if nw > 0 {
			_, _ = c.r.Discard(nw)
			total += int64(nw)
			b = b[nw:]
		}
		if werr != nil {
			return total, werr
		}
		if nw == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// UnwrapTCP returns the underlying *net.TCPConn when no unread bytes remain
// buffered in the PeekConn reader.
func (c *PeekConn) UnwrapTCP() (*net.TCPConn, bool) {
	if c == nil || c.r == nil || c.r.Buffered() != 0 {
		return nil, false
	}
	return unwrapTCPConn(c.Conn)
}

// Mixed is a one-port protocol multiplexer supporting HTTP/1.x, HTTP CONNECT,
// unencrypted HTTP/2 (H2C), SOCKS4/4a, and SOCKS5 (TCP CONNECT & UDP ASSOCIATE).
type Mixed struct {
	sharedTunnels        bool
	Backend              Backend
	H2CHandler           http.Handler
	RequireAuth          bool
	Auth                 *Authenticator
	authPtr              atomic.Pointer[Authenticator]
	TrustProxyHdrs       bool
	AllowLegacyProtocols bool
	TLSConfig            *tls.Config
	Tunnels              *TunnelRegistry
	SOCKS5Auth           func(username, password string) bool
	ErrorLog             *log.Logger

	mu         sync.Mutex
	listeners  map[net.Listener]struct{}
	httpServer *http.Server
	chanLn     *chanListener
	baseCtx    context.Context
	cancel     context.CancelFunc
	activeWg   sync.WaitGroup
	closed     atomic.Bool
}

// NewMixed constructs a Mixed multiplexer backed by b.
func NewMixed(b Backend) *Mixed {
	return &Mixed{
		Backend:              b,
		AllowLegacyProtocols: true,
		Tunnels:              NewTunnelRegistry(),
	}
}

// NewMixedFromSpec constructs a Mixed multiplexer configured from spec.
func NewMixedFromSpec(spec Spec) (*Mixed, error) {
	if spec.Backend == nil {
		return nil, ErrNilBackend
	}
	auth, err := NewAuthenticator(spec.Auth, spec.Users)
	if err != nil {
		return nil, err
	}
	var tlsCfg *tls.Config
	if spec.TLS != nil && spec.TLS.Enabled {
		cfg, _, _, err := buildHTTPSTLSConfig(spec.TLS, spec.ACME)
		if err != nil {
			return nil, err
		}
		tlsCfg = cfg
	}
	allowLegacy := spec.AllowLegacyProtocols
	if auth.Required() || tlsCfg != nil {
		allowLegacy = false
	}
	tunnels := spec.Tunnels
	if tunnels == nil {
		tunnels = NewTunnelRegistry()
	}
	return &Mixed{sharedTunnels: spec.Tunnels != nil,
		Backend:              spec.Backend,
		RequireAuth:          auth.Required(),
		Auth:                 auth,
		TrustProxyHdrs:       spec.TrustProxyHdrs,
		AllowLegacyProtocols: allowLegacy,
		TLSConfig:            tlsCfg,
		Tunnels:              tunnels,
	}, nil
}

func (m *Mixed) authenticator() *Authenticator {
	if m == nil {
		return nil
	}
	if a := m.authPtr.Load(); a != nil {
		return a
	}
	return m.Auth
}

// UpdateUsers atomically replaces the active user and token credentials on m.
func (m *Mixed) UpdateUsers(cfg UserUpdateConfig) error {
	if m == nil {
		return nil
	}
	users := userSpecsFromUpdateConfig(cfg)
	if a := m.authenticator(); a != nil {
		a.Update(users, cfg.Tokens)
		return nil
	}
	a, err := NewAuthenticator(&AuthSpec{
		Required: len(users) > 0 || len(cfg.Tokens) > 0,
		Users:    users,
		Tokens:   cfg.Tokens,
	}, nil)
	if err != nil {
		return err
	}
	m.authPtr.Store(a)
	return nil
}

func userSpecsFromUpdateConfig(cfg UserUpdateConfig) []UserSpec {
	if len(cfg.Users) == 0 {
		return nil
	}
	out := make([]UserSpec, len(cfg.Users))
	for i, u := range cfg.Users {
		out[i] = UserSpec{
			ID:       u.ID,
			Username: u.Username,
			Password: u.Password,
			Token:    u.Token,
			UUID:     u.UUID,
			Flow:     u.Flow,
		}
	}
	return out
}

func (m *Mixed) tunnelRegistry() *TunnelRegistry {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	if m.Tunnels == nil {
		m.Tunnels = NewTunnelRegistry()
	}
	reg := m.Tunnels
	m.mu.Unlock()
	return reg
}

// Serve accepts incoming connections on ln and dispatches each to ServeConn
// until ln is closed or Shutdown/Close is called.
func (m *Mixed) Serve(ln net.Listener) error {
	if m.Backend == nil {
		return ErrNilBackend
	}
	if m.closed.Load() {
		return net.ErrClosed
	}

	if m.TLSConfig != nil {
		ln = tls.NewListener(ln, m.TLSConfig.Clone())
	}

	m.mu.Lock()
	if m.closed.Load() {
		m.mu.Unlock()
		return net.ErrClosed
	}
	baseCtx := m.ensureServerLocked()
	if m.listeners == nil {
		m.listeners = make(map[net.Listener]struct{})
	}
	m.listeners[ln] = struct{}{}
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.listeners, ln)
		last := len(m.listeners) == 0 && m.closed.CompareAndSwap(false, true)
		m.mu.Unlock()
		if last {
			_ = m.Shutdown(context.Background())
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if m.closed.Load() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		m.activeWg.Add(1)
		go func(c net.Conn) {
			defer m.activeWg.Done()
			if err := m.ServeConn(baseCtx, c); err != nil && m.ErrorLog != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					m.ErrorLog.Printf("inbound: %v", err)
				}
			}
		}(conn)
	}
}

func (m *Mixed) ensureServer() context.Context {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.ensureServerLocked()
}
func (m *Mixed) ensureServerLocked() context.Context {
	if m.baseCtx == nil {
		m.baseCtx, m.cancel = context.WithCancel(context.Background())
	}
	if m.chanLn == nil {
		m.chanLn = newChanListener()
		m.httpServer = m.newHTTPServer(m.httpHandler(m.Backend))
		m.activeWg.Add(1)
		go func(srv *http.Server, ln *chanListener) {
			defer m.activeWg.Done()
			_ = srv.Serve(ln)
		}(m.httpServer, m.chanLn)
	}
	return m.baseCtx
}

func (m *Mixed) newHTTPServer(handler http.Handler) *http.Server {
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(m.AllowLegacyProtocols)
	return &http.Server{
		Handler:             handler,
		Protocols:           &protos,
		ReadHeaderTimeout:   5 * time.Second,
		IdleTimeout:         60 * time.Second,
		MaxHeaderBytes:      32 << 10,
		MaxHeaderValueCount: 128,
		ErrorLog:            m.ErrorLog,
	}
}

// Shutdown gracefully shuts down the multiplexer, closing listeners and waiting
// for active connections and tunnels until ctx expires.
func (m *Mixed) Shutdown(ctx context.Context) error {
	m.closed.Store(true)

	m.mu.Lock()
	for ln := range m.listeners {
		_ = ln.Close()
	}
	srv := m.httpServer
	chanLn := m.chanLn
	cancel := m.cancel
	tunnels := m.Tunnels
	m.mu.Unlock()

	drainCtx := ctx
	var cancelDrain context.CancelFunc
	if drainCtx == nil || drainCtx.Done() == nil {
		drainCtx, cancelDrain = context.WithTimeout(context.Background(), 0)
		defer cancelDrain()
	}

	drainErrCh := make(chan error, 1)
	if !m.sharedTunnels && tunnels != nil {
		go func() {
			drainErrCh <- tunnels.Drain(drainCtx)
		}()
	} else {
		drainErrCh <- nil
	}

	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
	}
	if chanLn != nil {
		_ = chanLn.Close()
	}
	if drainErr := <-drainErrCh; err == nil {
		err = drainErr
	}
	if cancel != nil {
		cancel()
	}

	done := make(chan struct{})
	go func() {
		m.activeWg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return err
	case <-ctx.Done():
		if err == nil {
			return ctx.Err()
		}
		return err
	}
}

// Close immediately closes all listeners and active HTTP server connections.
func (m *Mixed) Close() error {
	m.closed.Store(true)

	m.mu.Lock()
	for ln := range m.listeners {
		_ = ln.Close()
	}
	srv := m.httpServer
	chanLn := m.chanLn
	cancel := m.cancel
	m.mu.Unlock()

	var err error
	if srv != nil {
		err = srv.Close()
	}
	if chanLn != nil {
		_ = chanLn.Close()
	}
	if cancel != nil {
		cancel()
	}
	m.activeWg.Wait()
	return err
}

// ServeConn sniffs the protocol on conn and handles it until completion or
// context cancellation.
func (m *Mixed) ServeConn(ctx context.Context, conn net.Conn) error {
	if m.Backend == nil {
		_ = conn.Close()
		return ErrNilBackend
	}

	pc := NewPeekConn(conn)
	_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	first, err := pc.Peek(1)
	if err != nil {
		_ = pc.Close()
		return err
	}

	switch first[0] {
	case 0x04:
		defer pc.Close()
		if !m.AllowLegacyProtocols {
			_ = writeSOCKS4Reply(pc, socks4RepRejected, nil)
			return errors.New("inbound: legacy protocol SOCKS4 disabled")
		}
		auth := m.authenticator()
		if m.RequireAuth || (auth != nil && auth.Required()) {
			_ = writeSOCKS4Reply(pc, socks4RepRejected, nil)
			return errors.New("socks4: authentication required")
		}
		return m.serveSOCKS4(ctx, pc)
	case 0x05:
		defer pc.Close()
		return m.serveSOCKS5(ctx, pc)
	case 'P':
		if isH2C, err := looksLikeH2C(pc); err == nil && isH2C {
			if !m.AllowLegacyProtocols {
				_ = pc.Close()
				return errors.New("inbound: legacy protocol H2C disabled")
			}
			_ = pc.SetReadDeadline(time.Time{})
			return m.serveHTTP(ctx, pc, true)
		}
	}

	if ok, err := looksLikeHTTP(pc); err == nil && ok {
		_ = pc.SetReadDeadline(time.Time{})
		return m.serveHTTP(ctx, pc, false)
	}

	_ = pc.Close()
	return ErrUnsupportedProtocol
}

func looksLikeH2C(pc *PeekConn) (bool, error) {
	b, err := pc.Peek(4)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(b, h2Preface[:4]) {
		return false, nil
	}
	full, err := pc.Peek(len(h2Preface))
	if err != nil {
		return false, err
	}
	return bytes.Equal(full, h2Preface), nil
}

func looksLikeHTTP(pc *PeekConn) (bool, error) {
	b, err := pc.Peek(4)
	if err != nil {
		return false, err
	}
	for _, prefix := range httpMethodPrefixes {
		if len(prefix) == 4 && bytes.Equal(b, prefix) {
			return true, nil
		}
		if len(prefix) > 4 && bytes.Equal(b, prefix[:4]) {
			full, err := pc.Peek(len(prefix))
			if err != nil {
				return false, err
			}
			if bytes.Equal(full, prefix) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (m *Mixed) serveHTTP(ctx context.Context, pc *PeekConn, isH2C bool) error {
	tc := newTrackedConn(pc)

	m.mu.Lock()
	chanLn := m.chanLn
	m.mu.Unlock()

	if chanLn != nil && (!isH2C || m.H2CHandler == nil) {
		if !chanLn.enqueue(tc) {
			_ = tc.Close()
			return net.ErrClosed
		}
		select {
		case <-tc.done:
			return nil
		case <-ctx.Done():
			_ = tc.Close()
			<-tc.done
			return ctx.Err()
		}
	}

	handler := http.Handler(m.Backend)
	if isH2C && m.H2CHandler != nil {
		handler = m.H2CHandler
	}
	srv := m.newHTTPServer(m.httpHandler(handler))
	singleLn := newSingleConnListener(tc)
	_ = srv.Serve(singleLn)

	select {
	case <-tc.done:
		return nil
	case <-ctx.Done():
		_ = srv.Close()
		_ = tc.Close()
		<-tc.done
		return ctx.Err()
	}
}

func (m *Mixed) httpHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := m.authenticator()
		if auth != nil || m.RequireAuth {
			subj, ok, err := auth.authenticateHTTP(r, m.RequireAuth)
			if !ok || err != nil {
				w.Header().Set("Proxy-Authenticate", `Basic realm="trecta", Bearer realm="trecta"`)
				http.Error(w, http.StatusText(http.StatusProxyAuthRequired), http.StatusProxyAuthRequired)
				return
			}
			if hasSubjectData(subj) {
				r = r.WithContext(WithSubject(r.Context(), subj))
			}
		}
		next.ServeHTTP(w, r)
	})
}

func hasSubjectData(s pipeline.Subject) bool {
	return s.ID != "" || s.Profile != "" || s.Pool != "" || s.StickyKey != "" || s.AuthMethod != "" || len(s.Tags) > 0
}

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// relayConn copies bytes bidirectionally between a and b until both directions
// complete or ctx is cancelled.
func relayConn(ctx context.Context, a, b net.Conn) error {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stopCancel()

	done := make(chan error, 1)
	go func() {
		_, err := SpliceRelayChunked(ctx, b, a, 0, nil)
		done <- err
	}()

	_, errB := SpliceRelayChunked(ctx, a, b, 0, nil)
	errA := <-done
	_ = a.Close()
	_ = b.Close()

	if errA != nil && !errors.Is(errA, net.ErrClosed) {
		return errA
	}
	if errB != nil && !errors.Is(errB, net.ErrClosed) {
		return errB
	}
	return nil
}

const spliceChunkSize int64 = 1 << 20 // 1 MiB

func unwrapTCPConn(v any) (*net.TCPConn, bool) {
	for range 8 {
		if v == nil {
			return nil, false
		}
		switch c := v.(type) {
		case *net.TCPConn:
			return c, c != nil
		case *tls.Conn:
			return nil, false
		case *PeekConn:
			if c == nil || c.r == nil || c.r.Buffered() != 0 {
				return nil, false
			}
			v = c.Conn
		case interface{ Unwrap() net.Conn }:
			v = c.Unwrap()
		default:
			return nil, false
		}
	}
	return nil, false
}

func drainBufferedIfAny(dst io.Writer, src io.Reader, idleTimeout time.Duration, counter *atomic.Int64) (int64, error) {
	drainer, ok := src.(interface {
		DrainBuffered(io.Writer) (int64, error)
	})
	if !ok {
		return 0, nil
	}
	if idleTimeout > 0 {
		setWriteDeadline(dst, time.Now().Add(idleTimeout))
	}
	n, err := drainer.DrainBuffered(dst)
	if n > 0 && counter != nil {
		counter.Add(n)
	}
	return n, err
}

func copyChunkedBuffered(ctx context.Context, dst io.Writer, src io.Reader, idleTimeout time.Duration, counter *atomic.Int64) (int64, error) {
	bufPtr := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bufPtr)

	var total int64
	for {
		if ctx != nil && ctx.Err() != nil {
			return total, ctx.Err()
		}
		if idleTimeout > 0 {
			deadline := time.Now().Add(idleTimeout)
			setReadDeadline(src, deadline)
			setWriteDeadline(dst, deadline)
		}
		lr := io.LimitedReader{R: src, N: spliceChunkSize}
		n, err := io.CopyBuffer(dst, &lr, *bufPtr)
		if n > 0 {
			total += n
			if counter != nil {
				counter.Add(n)
			}
		}
		if err != nil {
			return total, err
		}
		if lr.N > 0 {
			closeWriteAny(dst)
			return total, nil
		}
	}
}

func setReadDeadline(r any, t time.Time) {
	if d, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = d.SetReadDeadline(t)
	}
}

func setWriteDeadline(w any, t time.Time) {
	if d, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(t)
	}
}

func closeWriteAny(w any) {
	if cw, ok := w.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

type trackedConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func newTrackedConn(c net.Conn) *trackedConn {
	return &trackedConn{
		Conn: c,
		done: make(chan struct{}),
	}
}

func (tc *trackedConn) Close() error {
	err := tc.Conn.Close()
	tc.once.Do(func() { close(tc.done) })
	return err
}

func (tc *trackedConn) CloseWrite() error {
	if cw, ok := tc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Unwrap returns the underlying net.Conn wrapped by trackedConn.
func (tc *trackedConn) Unwrap() net.Conn {
	return tc.Conn
}

type chanListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{
		ch:     make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case l.ch <- c:
		return true
	case <-l.closed:
		return false
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return dummyAddr("inbound-mux") }

type singleConnListener struct {
	conn net.Conn
	once sync.Once
}

func newSingleConnListener(c net.Conn) *singleConnListener {
	return &singleConnListener{conn: c}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c == nil {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type dummyAddr string

func (a dummyAddr) Network() string { return string(a) }
func (a dummyAddr) String() string  { return string(a) }
