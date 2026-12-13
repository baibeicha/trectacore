package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxCaptureBytes = 64 * 1024
	defaultIdleTimeout     = 90 * time.Second
)

// Exchange represents a single decrypted HTTP request/response pair observed
// by the MITM interceptor.
type Exchange struct {
	ID          string        `json:"id"`
	Method      string        `json:"method"`
	URL         string        `json:"url"`
	Host        string        `json:"host"`
	ReqHeaders  http.Header   `json:"req_headers,omitempty"`
	ReqBody     []byte        `json:"req_body,omitempty"`
	StatusCode  int           `json:"status_code"`
	RespHeaders http.Header   `json:"resp_headers,omitempty"`
	RespBody    []byte        `json:"resp_body,omitempty"`
	Duration    time.Duration `json:"duration"`
	Subject     string        `json:"subject,omitempty"`
	Timestamp   time.Time     `json:"timestamp"`
}

// Config configures an Interceptor.
type Config struct {
	CA              *CA
	BypassDomains   []string
	BypassSuffixes  []string
	MaxCaptureBytes int
	IdleTimeout     time.Duration
	EnableHTTP2     bool
	OnExchange      func(Exchange)

	// WrapRequestBody optionally wraps an outgoing request body stream for
	// streaming inspection or transformation without full-body RAM buffering.
	WrapRequestBody func(req *http.Request, body io.ReadCloser) (io.ReadCloser, error)

	// WrapResponseBody optionally wraps an incoming response body stream for
	// streaming inspection or transformation without full-body RAM buffering.
	WrapResponseBody func(req *http.Request, resp *http.Response, body io.ReadCloser) (io.ReadCloser, error)

	// CheckRequest optionally validates each decrypted inner HTTP request
	// (including Host/Port, SSRF, policy, and routing) before forwarding upstream.
	CheckRequest func(ctx context.Context, req *http.Request) error
}

// Interceptor handles HTTP CONNECT tunnels, performing TLS MITM decryption
// when appropriate and transparent tunneling for bypassed or non-TLS traffic.
type Interceptor struct {
	ca               *CA
	bypassDomains    map[string]struct{}
	bypassSuffixes   []string
	maxCaptureBytes  int
	idleTimeout      time.Duration
	enableHTTP2      bool
	onExchange       func(Exchange)
	wrapRequestBody  func(req *http.Request, body io.ReadCloser) (io.ReadCloser, error)
	wrapResponseBody func(req *http.Request, resp *http.Response, body io.ReadCloser) (io.ReadCloser, error)
	checkRequest     func(ctx context.Context, req *http.Request) error
	seq              atomic.Uint64
}

// NewInterceptor creates an Interceptor from Config.
func NewInterceptor(cfg Config) *Interceptor {
	domains := make(map[string]struct{}, len(cfg.BypassDomains))
	for _, d := range cfg.BypassDomains {
		if norm := normalizeMITMHost(d); norm != "" {
			domains[norm] = struct{}{}
		}
	}

	suffixes := make([]string, 0, len(cfg.BypassSuffixes))
	for _, s := range cfg.BypassSuffixes {
		norm := strings.ToLower(strings.TrimSpace(s))
		norm = strings.TrimSuffix(norm, ".")
		norm = strings.TrimPrefix(norm, "*")
		if norm != "" {
			suffixes = append(suffixes, norm)
		}
	}

	maxCap := cfg.MaxCaptureBytes
	if maxCap <= 0 {
		maxCap = defaultMaxCaptureBytes
	}
	idleTimeout := cfg.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}

	return &Interceptor{
		ca:               cfg.CA,
		bypassDomains:    domains,
		bypassSuffixes:   suffixes,
		maxCaptureBytes:  maxCap,
		idleTimeout:      idleTimeout,
		enableHTTP2:      cfg.EnableHTTP2,
		onExchange:       cfg.OnExchange,
		wrapRequestBody:  cfg.WrapRequestBody,
		wrapResponseBody: cfg.WrapResponseBody,
		checkRequest:     cfg.CheckRequest,
	}
}

// ShouldBypass reports whether host matches the configured bypass domains or suffixes.
func (i *Interceptor) ShouldBypass(host string) bool {
	if i == nil {
		return true
	}
	norm := normalizeMITMHost(host)
	if norm == "" {
		return false
	}
	if _, ok := i.bypassDomains[norm]; ok {
		return true
	}
	for _, suf := range i.bypassSuffixes {
		if strings.HasPrefix(suf, ".") {
			if strings.HasSuffix(norm, suf) || norm == suf[1:] {
				return true
			}
		} else {
			if norm == suf || strings.HasSuffix(norm, "."+suf) {
				return true
			}
		}
	}
	return false
}

// ServeConnect handles an HTTP CONNECT request. After sending 200 Connection
// Established and hijacking the connection, it either tunnels transparently
// (for bypassed hosts or non-TLS traffic) or performs TLS MITM and forwards
// decrypted HTTP/1.1 requests through rt.
func (i *Interceptor) ServeConnect(
	w http.ResponseWriter,
	r *http.Request,
	dialUpstream func(ctx context.Context, network, addr string) (net.Conn, error),
	rt http.RoundTripper,
) {
	targetAddr := r.Host
	if targetAddr == "" && r.URL != nil {
		targetAddr = r.URL.Host
	}
	if targetAddr == "" {
		http.Error(w, "missing CONNECT target", http.StatusBadRequest)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	rawConn, brw, err := hj.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rawConn.Close()

	if _, err := rawConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	// Wrap rawConn with brw.Reader so any already-buffered client bytes are preserved.
	clientConn := &bufferedConn{
		Conn: rawConn,
		r:    brw.Reader,
	}

	host := normalizeMITMHost(targetAddr)
	if i == nil || i.ca == nil || i.ShouldBypass(host) {
		i.tunnel(r.Context(), clientConn, targetAddr, dialUpstream)
		return
	}

	// Peek the first byte to detect TLS ClientHello (0x16).
	firstByte, err := brw.Reader.Peek(1)
	if err != nil || len(firstByte) == 0 || firstByte[0] != 0x16 {
		i.tunnel(r.Context(), clientConn, targetAddr, dialUpstream)
		return
	}

	tenantID := strings.TrimSpace(r.Header.Get("X-Trecta-Tenant"))
	nextProtos := []string{"http/1.1"}
	if i.enableHTTP2 {
		nextProtos = []string{"h2", "http/1.1"}
	}
	tlsCfg := &tls.Config{
		NextProtos: nextProtos,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			sni := host
			if chi != nil && chi.ServerName != "" {
				if i.ShouldBypass(chi.ServerName) {
					return nil, fmt.Errorf("mitm: SNI %q is bypassed", chi.ServerName)
				}
				sni = chi.ServerName
			}
			if tenantID != "" {
				return i.ca.CertForTenantHost(tenantID, sni)
			}
			return i.ca.CertForHost(sni)
		},
	}

	tlsConn := tls.Server(clientConn, tlsCfg)
	if err := tlsConn.HandshakeContext(r.Context()); err != nil {
		return
	}
	defer tlsConn.Close()

	subject := r.Header.Get("X-Trecta-Subject")
	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		i.serveHTTP2Stream(r.Context(), tlsConn, targetAddr, host, subject, rt)
		return
	}
	i.serveHTTPSStream(r.Context(), tlsConn, targetAddr, host, subject, rt)
}

var (
	mitmRelayBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 32*1024)
			return &b
		},
	}
	mitmReaderPool = sync.Pool{
		New: func() any {
			return bufio.NewReaderSize(nil, 8*1024)
		},
	}
)

func copyStreamPooled(dst io.Writer, src io.Reader) {
	bp := mitmRelayBufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(dst, src, *bp)
	mitmRelayBufPool.Put(bp)
}

func (i *Interceptor) tunnel(
	ctx context.Context,
	clientConn net.Conn,
	targetAddr string,
	dialUpstream func(ctx context.Context, network, addr string) (net.Conn, error),
) {
	if dialUpstream == nil {
		return
	}
	upConn, err := dialUpstream(ctx, "tcp", targetAddr)
	if err != nil {
		return
	}
	defer upConn.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		copyStreamPooled(upConn, clientConn)
		if cw, ok := upConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	copyStreamPooled(clientConn, upConn)
	if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	wg.Wait()
}

func (i *Interceptor) serveHTTPSStream(
	ctx context.Context,
	tlsConn *tls.Conn,
	targetAddr string,
	host string,
	subject string,
	rt http.RoundTripper,
) {
	if rt == nil {
		rt = http.DefaultTransport
	}

	br := mitmReaderPool.Get().(*bufio.Reader)
	br.Reset(tlsConn)
	defer func() {
		br.Reset(nil)
		mitmReaderPool.Put(br)
	}()
	for {
		if i.idleTimeout > 0 {
			_ = tlsConn.SetReadDeadline(time.Now().Add(i.idleTimeout))
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if i.idleTimeout > 0 {
			_ = tlsConn.SetReadDeadline(time.Time{})
		}

		start := time.Now()
		reqHost := req.Host
		if reqHost == "" {
			reqHost = targetAddr
		}

		outReq := req.Clone(ctx)
		outReq.RequestURI = ""
		outReq.URL.Scheme = "https"
		outReq.URL.Host = reqHost

		if i.checkRequest != nil {
			if err := i.checkRequest(outReq.Context(), outReq); err != nil {
				i.writeHTTP1Status(tlsConn, http.StatusForbidden, "mitm request blocked: "+err.Error())
				return
			}
		}

		var reqCap *captureReadCloser
		if req.Body != nil {
			reqCap = newCaptureReadCloser(req.Body, i.maxCaptureBytes)
			outReq.Body = reqCap
		}
		if err := i.applyRequestBodyHook(outReq); err != nil {
			if reqCap != nil {
				_ = reqCap.Close()
			}
			i.writeHTTP1Error(tlsConn, err)
			return
		}

		resp, err := rt.RoundTrip(outReq)
		if outReq.Body != nil {
			_ = outReq.Body.Close()
		}
		if err != nil {
			i.writeHTTP1Error(tlsConn, err)
			return
		}

		if err := i.applyResponseBodyHook(outReq, resp); err != nil {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			i.writeHTTP1Error(tlsConn, err)
			return
		}

		var respCap *captureReadCloser
		if resp.Body != nil {
			respCap = newCaptureReadCloser(resp.Body, i.maxCaptureBytes)
			resp.Body = respCap
		}

		writeErr := resp.Write(tlsConn)
		if respCap != nil {
			_ = respCap.Close()
		}

		if i.onExchange != nil {
			var reqBody, respBody []byte
			if reqCap != nil {
				reqBody = reqCap.Captured()
			}
			if respCap != nil {
				respBody = respCap.Captured()
			}
			ex := Exchange{
				ID:          fmt.Sprintf("ex-%d-%d", start.UnixNano(), i.seq.Add(1)),
				Method:      req.Method,
				URL:         outReq.URL.String(),
				Host:        host,
				ReqHeaders:  req.Header.Clone(),
				ReqBody:     reqBody,
				StatusCode:  resp.StatusCode,
				RespHeaders: resp.Header.Clone(),
				RespBody:    respBody,
				Duration:    time.Since(start),
				Subject:     subject,
				Timestamp:   start,
			}
			i.onExchange(ex)
		}

		if writeErr != nil || req.Close || resp.Close || !req.ProtoAtLeast(1, 1) {
			return
		}
	}
}

type singleConnListener struct {
	conn net.Conn
	addr net.Addr
	once sync.Once
	done chan struct{}
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	return &singleConnListener{
		conn: conn,
		addr: conn.LocalAddr(),
		done: make(chan struct{}),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() {
		c = l.conn
	})
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.addr
}

func (i *Interceptor) serveHTTP2Stream(
	ctx context.Context,
	tlsConn *tls.Conn,
	targetAddr string,
	host string,
	subject string,
	rt http.RoundTripper,
) {
	if rt == nil {
		rt = http.DefaultTransport
	}
	ln := newSingleConnListener(tlsConn)
	defer ln.Close()

	srv := &http.Server{
		IdleTimeout:       i.idleTimeout,
		ReadHeaderTimeout: 30 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				_ = ln.Close()
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			start := time.Now()
			reqHost := req.Host
			if reqHost == "" {
				reqHost = targetAddr
			}

			outReq := req.Clone(req.Context())
			outReq.RequestURI = ""
			outReq.URL.Scheme = "https"
			outReq.URL.Host = reqHost

			if i.checkRequest != nil {
				if err := i.checkRequest(outReq.Context(), outReq); err != nil {
					http.Error(w, "mitm request blocked: "+err.Error(), http.StatusForbidden)
					return
				}
			}

			var reqCap *captureReadCloser
			if req.Body != nil {
				reqCap = newCaptureReadCloser(req.Body, i.maxCaptureBytes)
				outReq.Body = reqCap
			}
			if err := i.applyRequestBodyHook(outReq); err != nil {
				if reqCap != nil {
					_ = reqCap.Close()
				}
				http.Error(w, "mitm upstream error: "+err.Error(), http.StatusBadGateway)
				return
			}

			resp, err := rt.RoundTrip(outReq)
			if outReq.Body != nil {
				_ = outReq.Body.Close()
			}
			if err != nil {
				status := http.StatusBadGateway
				var statusErr interface{ HTTPStatus() int }
				if errors.As(err, &statusErr) {
					status = statusErr.HTTPStatus()
				}
				http.Error(w, "mitm upstream error: "+err.Error(), status)
				return
			}
			defer resp.Body.Close()

			if err := i.applyResponseBodyHook(outReq, resp); err != nil {
				http.Error(w, "mitm upstream error: "+err.Error(), http.StatusBadGateway)
				return
			}

			var respCap *captureReadCloser
			var bodyReader io.Reader = resp.Body
			if resp.Body != nil {
				respCap = newCaptureReadCloser(resp.Body, i.maxCaptureBytes)
				bodyReader = respCap
			}

			for k, vals := range resp.Header {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, bodyReader)
			if respCap != nil {
				_ = respCap.Close()
			}

			if i.onExchange != nil {
				var reqBody, respBody []byte
				if reqCap != nil {
					reqBody = reqCap.Captured()
				}
				if respCap != nil {
					respBody = respCap.Captured()
				}
				i.onExchange(Exchange{
					ID:          fmt.Sprintf("ex-%d-%d", start.UnixNano(), i.seq.Add(1)),
					Method:      req.Method,
					URL:         outReq.URL.String(),
					Host:        host,
					ReqHeaders:  req.Header.Clone(),
					ReqBody:     reqBody,
					StatusCode:  resp.StatusCode,
					RespHeaders: resp.Header.Clone(),
					RespBody:    respBody,
					Duration:    time.Since(start),
					Subject:     subject,
					Timestamp:   start,
				})
			}
		}),
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	_ = srv.Serve(ln)
}

func (i *Interceptor) applyRequestBodyHook(outReq *http.Request) error {
	if i.wrapRequestBody == nil || outReq.Body == nil {
		return nil
	}
	wrapped, err := i.wrapRequestBody(outReq, outReq.Body)
	if err != nil {
		return err
	}
	if wrapped != nil {
		outReq.Body = wrapped
	}
	return nil
}

func (i *Interceptor) applyResponseBodyHook(outReq *http.Request, resp *http.Response) error {
	if i.wrapResponseBody == nil || resp.Body == nil {
		return nil
	}
	wrapped, err := i.wrapResponseBody(outReq, resp, resp.Body)
	if err != nil {
		return err
	}
	if wrapped != nil {
		resp.Body = wrapped
	}
	return nil
}

func (i *Interceptor) writeHTTP1Error(conn net.Conn, err error) {
	status := http.StatusBadGateway
	var statusErr interface{ HTTPStatus() int }
	if errors.As(err, &statusErr) {
		status = statusErr.HTTPStatus()
	}
	i.writeHTTP1Status(conn, status, "mitm upstream error: "+err.Error())
}

func (i *Interceptor) writeHTTP1Status(conn net.Conn, status int, msg string) {
	errResp := &http.Response{
		StatusCode: status,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(msg)),
		Close:      true,
	}
	_ = errResp.Write(conn)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

type captureReadCloser struct {
	rc  io.ReadCloser
	max int
	buf bytes.Buffer
}

func newCaptureReadCloser(rc io.ReadCloser, max int) *captureReadCloser {
	return &captureReadCloser{
		rc:  rc,
		max: max,
	}
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 && c.buf.Len() < c.max {
		rem := c.max - c.buf.Len()
		if n < rem {
			rem = n
		}
		_, _ = c.buf.Write(p[:rem])
	}
	return n, err
}

func (c *captureReadCloser) Close() error {
	if c.rc == nil {
		return nil
	}
	return c.rc.Close()
}

func (c *captureReadCloser) Captured() []byte {
	if c.buf.Len() == 0 {
		return nil
	}
	return bytes.Clone(c.buf.Bytes())
}
