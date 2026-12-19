package masque

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	defaultALPN         = "h3"
	defaultDialTimeout  = 10 * time.Second
	defaultKeepAlive    = 15 * time.Second
	defaultMasquePort   = "443"
	masqueUDPPathPrefix = "/.well-known/masque/udp/"
	masqueIPPathPrefix  = "/.well-known/masque/ip/"
)

// ErrClosed is returned when dialing on a closed MASQUE Dialer.
var ErrClosed = errors.New("masque: dialer closed")

// Register registers the "masque" outbound transport factory with reg.
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	reg.Register("masque", func(spec transport.Spec) (transport.Dialer, error) {
		return NewDialer(spec)
	})
}

type masqueSession struct {
	udpConn    net.PacketConn
	quicTr     *quic.Transport
	quicConn   *quic.Conn
	h3Tr       *http3.Transport
	clientConn *http3.ClientConn
}

func (s *masqueSession) alive() bool {
	if s == nil || s.quicConn == nil || s.clientConn == nil {
		return false
	}
	return s.quicConn.Context().Err() == nil && s.clientConn.Context().Err() == nil
}

func (s *masqueSession) close() error {
	if s == nil {
		return nil
	}
	var firstErr error
	if s.clientConn != nil {
		if err := s.clientConn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "closed"); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.h3Tr != nil {
		if err := s.h3Tr.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.quicConn != nil {
		if err := s.quicConn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "closed"); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.quicTr != nil {
		if err := s.quicTr.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.udpConn != nil {
		if err := s.udpConn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Dialer is a multiplexed HTTP/3 MASQUE client supporting:
//   - HTTP/3 CONNECT (TCP streams)
//   - RFC 9298 CONNECT-UDP (QUIC Datagrams + HTTP/3 DATAGRAM capsule fallback)
//   - RFC 9484 CONNECT-IP (capsule-framed IP tunneling)
type Dialer struct {
	proxyAddr          string
	proxyHost          string
	proxyPort          string
	proxyAuthority     string
	serverName         string
	alpn               []string
	insecureSkipVerify bool
	timeout            time.Duration
	keepAlive          time.Duration
	localAddr          string
	headers            http.Header
	pathPrefix         string
	packetControl      func(network, address string, c syscall.RawConn) error
	guard              *ssrf.Guard
	resolver           dns.Resolver

	ctx    context.Context
	cancel context.CancelFunc

	dialMu sync.Mutex
	mu     sync.Mutex
	closed bool
	sess   *masqueSession
}

// NewDialer constructs a MASQUE Dialer from spec.
func NewDialer(spec transport.Spec) (*Dialer, error) {
	proxyAddr, host, port, pathPrefix, err := parseProxyAddr(spec.Addr, spec.Path)
	if err != nil {
		return nil, err
	}

	serverName := strings.TrimSpace(spec.ServerName)
	if serverName == "" {
		serverName = host
	}

	alpn := make([]string, 0, len(spec.ALPN))
	for _, p := range spec.ALPN {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			alpn = append(alpn, trimmed)
		}
	}
	if len(alpn) == 0 {
		alpn = []string{defaultALPN}
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	keepAlive := spec.KeepAlive
	if keepAlive <= 0 {
		keepAlive = defaultKeepAlive
	}

	hdrs := make(http.Header)
	for k, v := range spec.Headers {
		if strings.TrimSpace(k) != "" {
			hdrs.Set(k, v)
		}
	}
	if hdrs.Get("Proxy-Authorization") == "" {
		if spec.Bearer != "" {
			hdrs.Set("Proxy-Authorization", "Bearer "+spec.Bearer)
		} else if spec.Username != "" {
			token := base64.StdEncoding.EncodeToString([]byte(spec.Username + ":" + spec.Password))
			hdrs.Set("Proxy-Authorization", "Basic "+token)
		}
	}

	authority := strings.TrimSpace(spec.HostHeader)
	if authority == "" {
		authority = proxyAddr
	}

	ctx, cancel := context.WithCancel(context.Background())

	return &Dialer{
		proxyAddr:          proxyAddr,
		proxyHost:          host,
		proxyPort:          port,
		proxyAuthority:     authority,
		serverName:         serverName,
		alpn:               alpn,
		insecureSkipVerify: spec.InsecureSkipVerify,
		timeout:            timeout,
		keepAlive:          keepAlive,
		localAddr:          strings.TrimSpace(spec.LocalAddr),
		headers:            hdrs,
		pathPrefix:         pathPrefix,
		packetControl:      spec.PacketControl,
		guard:              spec.Guard,
		resolver:           spec.Resolver,
		ctx:                ctx,
		cancel:             cancel,
	}, nil
}

func parseProxyAddr(raw, specPath string) (addr, host, port, pathPrefix string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", "", "", errors.New("masque: proxy Addr is required")
	}
	if strings.Contains(trimmed, "://") {
		u, parseErr := url.Parse(trimmed)
		if parseErr != nil {
			return "", "", "", "", fmt.Errorf("masque: invalid proxy URL %q: %w", raw, parseErr)
		}
		trimmed = u.Host
		if u.Path != "" && u.Path != "/" {
			pathPrefix = strings.TrimRight(u.Path, "/")
		}
	}
	if p := strings.TrimSpace(specPath); p != "" && p != "/" {
		pathPrefix = strings.TrimRight(p, "/")
	}

	h, p, splitErr := net.SplitHostPort(trimmed)
	if splitErr != nil {
		// Allow bare host or IPv6 literal without port -> default to :443.
		bare := strings.Trim(trimmed, "[]")
		if bare == "" {
			return "", "", "", "", fmt.Errorf("masque: invalid proxy address %q", raw)
		}
		h = bare
		p = defaultMasquePort
	}
	if h == "" || p == "" {
		return "", "", "", "", fmt.Errorf("masque: invalid proxy address %q", raw)
	}
	return net.JoinHostPort(h, p), h, p, pathPrefix, nil
}

// DialContext opens a TCP stream (HTTP/3 CONNECT) or connected UDP association (RFC 9298 CONNECT-UDP).
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "tcp", "tcp4", "tcp6":
		return d.dialTCP(ctx, addr)
	case "udp", "udp4", "udp6":
		return d.dialUDP(ctx, addr)
	default:
		return nil, fmt.Errorf("masque: unsupported network %q", network)
	}
}

// DialPacket opens an RFC 9298 CONNECT-UDP packet association to addr.
func (d *Dialer) DialPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return d.dialUDP(ctx, addr)
}

// DialIPTunnel opens an RFC 9484 CONNECT-IP tunnel for target (default "*" if empty) and all IP protocols ("*").
func (d *Dialer) DialIPTunnel(ctx context.Context, target string) (*IPTunnelConn, error) {
	return d.DialIPTunnelProto(ctx, target, "*")
}

// DialIPTunnelProto opens an RFC 9484 CONNECT-IP tunnel for target and ipProto (e.g. "*", "6", "17").
func (d *Dialer) DialIPTunnelProto(ctx context.Context, target, ipProto string) (*IPTunnelConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	target = strings.TrimSpace(target)
	if target == "" {
		target = "*"
	}
	ipProto = strings.TrimSpace(ipProto)
	if ipProto == "" {
		ipProto = "*"
	}

	path := d.pathPrefix + masqueIPPathPrefix + url.PathEscape(target) + "/" + url.PathEscape(ipProto) + "/"
	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  "connect-ip",
		URL: &url.URL{
			Scheme: "https",
			Host:   d.proxyAuthority,
			Path:   path,
		},
		Host:   d.proxyAuthority,
		Header: d.cloneHeaders(),
	}
	req.Header.Set("Capsule-Protocol", "?1")

	sess, str, _, err := d.openTunnel(ctx, req)
	if err != nil {
		return nil, err
	}

	useDatagrams := d.supportsDatagrams(ctx, sess)
	return newIPTunnelConn(str, useDatagrams, sess.quicConn.LocalAddr(), masqueAddr{network: "ip", addr: target}), nil
}

func (d *Dialer) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("masque: invalid target address %q", addr)
	}
	target := net.JoinHostPort(host, port)

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Host:   target,
		Header: d.cloneHeaders(),
	}

	sess, str, _, err := d.openTunnel(ctx, req)
	if err != nil {
		return nil, err
	}

	return newH3StreamConn(str, sess.quicConn.LocalAddr(), masqueAddr{network: "tcp", addr: target}), nil
}

func (d *Dialer) dialUDP(ctx context.Context, addr string) (*udpPacketConn, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("masque: invalid UDP target address %q", addr)
	}
	target := net.JoinHostPort(host, port)
	path := d.pathPrefix + masqueUDPPathPrefix + url.PathEscape(host) + "/" + url.PathEscape(port) + "/"

	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  "connect-udp",
		URL: &url.URL{
			Scheme: "https",
			Host:   d.proxyAuthority,
			Path:   path,
		},
		Host:   d.proxyAuthority,
		Header: d.cloneHeaders(),
	}
	req.Header.Set("Capsule-Protocol", "?1")

	sess, str, _, err := d.openTunnel(ctx, req)
	if err != nil {
		return nil, err
	}

	var remoteAddr net.Addr = masqueAddr{network: "udp", addr: target}
	if udpAddr, resolveErr := net.ResolveUDPAddr("udp", target); resolveErr == nil {
		remoteAddr = udpAddr
	}

	useDatagrams := d.supportsDatagrams(ctx, sess)
	return newUDPPacketConn(str, useDatagrams, sess.quicConn.LocalAddr(), remoteAddr), nil
}

func (d *Dialer) supportsDatagrams(ctx context.Context, sess *masqueSession) bool {
	if sess == nil || sess.quicConn == nil || sess.clientConn == nil {
		return false
	}
	cs := sess.quicConn.ConnectionState()
	if !cs.SupportsDatagrams.Local || !cs.SupportsDatagrams.Remote {
		return false
	}
	// Wait briefly for server HTTP/3 SETTINGS if not yet received.
	select {
	case <-sess.clientConn.ReceivedSettings():
	case <-ctx.Done():
		return false
	case <-time.After(250 * time.Millisecond):
		return false
	}
	settings := sess.clientConn.Settings()
	return settings != nil && settings.EnableDatagrams
}

func (d *Dialer) openTunnel(ctx context.Context, req *http.Request) (*masqueSession, *http3.RequestStream, *http.Response, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := d.getSession(ctx)
		if err != nil {
			return nil, nil, nil, err
		}

		str, err := sess.clientConn.OpenRequestStream(ctx)
		if err != nil {
			lastErr = err
			if sess.alive() {
				return nil, nil, nil, err
			}
			d.invalidateSession(sess)
			if ctx.Err() != nil || d.isClosed() {
				return nil, nil, nil, err
			}
			continue
		}

		if err := str.SendRequestHeader(req.Clone(ctx)); err != nil {
			_ = str.Close()
			lastErr = err
			if sess.alive() {
				return nil, nil, nil, err
			}
			d.invalidateSession(sess)
			if ctx.Err() != nil || d.isClosed() {
				return nil, nil, nil, err
			}
			continue
		}

		resp, err := str.ReadResponse()
		if err != nil {
			_ = str.Close()
			lastErr = err
			if !sess.alive() && ctx.Err() == nil && !d.isClosed() {
				d.invalidateSession(sess)
				continue
			}
			return nil, nil, nil, err
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
			_ = str.Close()
			return nil, nil, nil, fmt.Errorf("masque: proxy rejected %s %s with HTTP %d", req.Method, req.URL.Path, resp.StatusCode)
		}

		return sess, str, resp, nil
	}
	if lastErr != nil {
		return nil, nil, nil, lastErr
	}
	return nil, nil, nil, errors.New("masque: failed to open tunnel")
}

func (d *Dialer) isClosed() bool {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	return closed
}

func (d *Dialer) getSession(ctx context.Context) (*masqueSession, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, ErrClosed
	}
	if d.sess.alive() {
		sess := d.sess
		d.mu.Unlock()
		return sess, nil
	}
	d.mu.Unlock()

	d.dialMu.Lock()
	defer d.dialMu.Unlock()

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, ErrClosed
	}
	if d.sess.alive() {
		sess := d.sess
		d.mu.Unlock()
		return sess, nil
	}
	stale := d.sess
	d.sess = nil
	d.mu.Unlock()

	if stale != nil {
		_ = stale.close()
	}

	sess, err := d.dialSession(ctx)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = sess.close()
		return nil, ErrClosed
	}
	d.sess = sess
	d.mu.Unlock()

	return sess, nil
}

func (d *Dialer) invalidateSession(target *masqueSession) {
	d.mu.Lock()
	var toClose *masqueSession
	if d.sess == target && target != nil {
		toClose = d.sess
		d.sess = nil
	}
	d.mu.Unlock()
	if toClose != nil {
		_ = toClose.close()
	}
}

func (d *Dialer) dialSession(ctx context.Context) (*masqueSession, error) {
	dialCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	// Cancel dial if Dialer.Close() is invoked concurrently.
	stopWatch := context.AfterFunc(d.ctx, cancel)
	defer stopWatch()

	remoteAddr, err := d.resolveProxyUDPAddr(dialCtx)
	if err != nil {
		return nil, err
	}

	laddr := ":0"
	if d.localAddr != "" {
		ip := net.ParseIP(d.localAddr)
		if ip == nil {
			return nil, fmt.Errorf("masque: invalid local_addr %q", d.localAddr)
		}
		laddr = net.JoinHostPort(ip.String(), "0")
	}

	lc := net.ListenConfig{Control: d.packetControl}
	udpConn, err := lc.ListenPacket(dialCtx, "udp", laddr)
	if err != nil {
		return nil, fmt.Errorf("masque: listen UDP: %w", err)
	}

	tlsCfg := &tls.Config{
		ServerName:         d.serverName,
		NextProtos:         append([]string(nil), d.alpn...),
		InsecureSkipVerify: d.insecureSkipVerify,
	}
	quicCfg := &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: d.keepAlive,
	}

	quicTr := &quic.Transport{Conn: udpConn}
	quicConn, err := quicTr.Dial(dialCtx, remoteAddr, tlsCfg, quicCfg)
	if err != nil {
		_ = quicTr.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("masque: QUIC dial %s: %w", remoteAddr, err)
	}

	h3Tr := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig:      quicCfg,
		EnableDatagrams: true,
	}
	clientConn := h3Tr.NewClientConn(quicConn)

	return &masqueSession{
		udpConn:    udpConn,
		quicTr:     quicTr,
		quicConn:   quicConn,
		h3Tr:       h3Tr,
		clientConn: clientConn,
	}, nil
}

func (d *Dialer) resolveProxyUDPAddr(ctx context.Context) (*net.UDPAddr, error) {
	if ip := net.ParseIP(d.proxyHost); ip != nil {
		portNum, err := net.LookupPort("udp", d.proxyPort)
		if err != nil {
			return nil, fmt.Errorf("masque: invalid port %q: %w", d.proxyPort, err)
		}
		return &net.UDPAddr{IP: ip, Port: portNum}, nil
	}
	if d.resolver != nil {
		ips, err := d.resolver.LookupIP(ctx, "ip", d.proxyHost)
		if err != nil {
			return nil, fmt.Errorf("masque: resolve %q: %w", d.proxyHost, err)
		}
		portNum, err := net.LookupPort("udp", d.proxyPort)
		if err != nil {
			return nil, fmt.Errorf("masque: invalid port %q: %w", d.proxyPort, err)
		}
		for _, ip := range ips {
			if ip.IsValid() {
				return &net.UDPAddr{IP: ip.Unmap().AsSlice(), Port: portNum}, nil
			}
		}
		return nil, fmt.Errorf("masque: no IP addresses resolved for %q", d.proxyHost)
	}
	addr, err := net.ResolveUDPAddr("udp", d.proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("masque: resolve %q: %w", d.proxyAddr, err)
	}
	return addr, nil
}

func (d *Dialer) cloneHeaders() http.Header {
	out := make(http.Header, len(d.headers)+1)
	for k, vals := range d.headers {
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

// Close closes the active MASQUE QUIC/HTTP3 session and prevents future dials.
func (d *Dialer) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	sess := d.sess
	d.sess = nil
	d.mu.Unlock()

	d.cancel()
	if sess != nil {
		return sess.close()
	}
	return nil
}
