// Package inbound implements the one-port protocol multiplexer (Mixed) and
// proxy protocol handlers (HTTP/1.x, H2C, SOCKS4/4a, SOCKS5) for trectacore.
package inbound

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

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

// Mixed is a one-port protocol multiplexer supporting HTTP/1.x, HTTP CONNECT,
// unencrypted HTTP/2 (H2C), SOCKS4/4a, and SOCKS5 (TCP CONNECT & UDP ASSOCIATE).
type Mixed struct {
	Backend        Backend
	H2CHandler     http.Handler
	RequireAuth    bool
	Auth           *Authenticator
	TrustProxyHdrs bool
	SOCKS5Auth     func(username, password string) bool
	ErrorLog       *log.Logger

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
	return &Mixed{Backend: b}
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
	return &Mixed{
		Backend:        spec.Backend,
		RequireAuth:    auth.Required(),
		Auth:           auth,
		TrustProxyHdrs: spec.TrustProxyHdrs,
	}, nil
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

	baseCtx := m.ensureServer()

	m.mu.Lock()
	if m.listeners == nil {
		m.listeners = make(map[net.Listener]struct{})
	}
	m.listeners[ln] = struct{}{}
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.listeners, ln)
		m.mu.Unlock()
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
	protos.SetUnencryptedHTTP2(true)
	return &http.Server{
		Handler:   handler,
		Protocols: &protos,
		ErrorLog:  m.ErrorLog,
	}
}

// Shutdown gracefully shuts down the multiplexer, closing listeners and waiting
// for active connections until ctx expires.
func (m *Mixed) Shutdown(ctx context.Context) error {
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
		err = srv.Shutdown(ctx)
	}
	if chanLn != nil {
		_ = chanLn.Close()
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
	first, err := pc.Peek(1)
	if err != nil {
		_ = pc.Close()
		return err
	}

	switch first[0] {
	case 0x04:
		defer pc.Close()
		if m.RequireAuth || (m.Auth != nil && m.Auth.Required()) {
			_ = writeSOCKS4Reply(pc, socks4RepRejected, nil)
			return errors.New("socks4: authentication required")
		}
		return m.serveSOCKS4(ctx, pc)
	case 0x05:
		defer pc.Close()
		return m.serveSOCKS5(ctx, pc)
	case 'P':
		if isH2C, err := looksLikeH2C(pc); err == nil && isH2C {
			return m.serveHTTP(ctx, pc, true)
		}
	}

	if ok, err := looksLikeHTTP(pc); err == nil && ok {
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
		if m.Auth != nil || m.RequireAuth {
			subj, ok, err := m.Auth.authenticateHTTP(r, m.RequireAuth)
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
		bufPtrA := relayBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(b, a, *bufPtrA)
		relayBufPool.Put(bufPtrA)
		closeWrite(b)
		done <- err
	}()

	bufPtrB := relayBufPool.Get().(*[]byte)
	_, errB := io.CopyBuffer(a, b, *bufPtrB)
	relayBufPool.Put(bufPtrB)
	closeWrite(a)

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
