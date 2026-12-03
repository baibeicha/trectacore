// Package vless implements an outbound VLESS v0 proxy transport supporting
// TCP, TLS, WebSocket, SplitHTTP (POST/GET streaming), UDP packet framing,
// and DialOnConn chaining.
package vless

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
	"github.com/baibeicha/trectacore/transport/internal/ws"
)

const (
	vlessVersion byte = 0x00

	cmdTCP byte = 0x01
	cmdUDP byte = 0x02

	atypIPv4   byte = 0x01
	atypDomain byte = 0x02
	atypIPv6   byte = 0x03

	defaultTimeout = 10 * time.Second
)

// Config configures a VLESS Dialer.
type Config struct {
	Addr               string
	UUID               string
	Flow               string
	TLS                bool
	ServerName         string
	ALPN               []string
	InsecureSkipVerify bool
	Transport          string
	Path               string
	HostHeader         string
	Headers            map[string]string
	LocalAddr          string
	Timeout            time.Duration
	Guard              *ssrf.Guard
	Control            func(network, address string, c syscall.RawConn) error
	PacketControl      func(network, address string, c syscall.RawConn) error
	Resolver           dns.Resolver
	BaseDialer         transport.Dialer
}

// Dialer establishes outbound TCP and UDP connections through a VLESS server.
type Dialer struct {
	serverAddr         string
	serverHost         string
	uuid               [16]byte
	flow               string
	tlsEnabled         bool
	serverName         string
	alpn               []string
	insecureSkipVerify bool
	transport          string
	path               string
	hostHeader         string
	headers            map[string]string
	timeout            time.Duration
	baseDialer         transport.Dialer
}

// New creates a VLESS Dialer from cfg.
func New(cfg Config) (*Dialer, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		return nil, errors.New("vless: empty server address")
	}
	uuidBytes, err := parseUUID(cfg.UUID)
	if err != nil {
		return nil, err
	}

	if _, _, err := net.SplitHostPort(addr); err != nil {
		defaultPort := "443"
		if !cfg.TLS {
			defaultPort = "80"
		}
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), defaultPort)
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("vless: invalid server address %q: %w", cfg.Addr, err)
	}

	tr := strings.ToLower(strings.TrimSpace(cfg.Transport))
	switch tr {
	case "", "tcp", "raw", "ws", "splithttp", "xhttp":
	default:
		return nil, fmt.Errorf("vless: unsupported transport %q", cfg.Transport)
	}
	if tr == "raw" {
		tr = "tcp"
	}
	if tr == "xhttp" {
		tr = "splithttp"
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	baseDialer := cfg.BaseDialer
	if baseDialer == nil {
		dd, err := transport.NewDirectDialer(transport.Spec{
			LocalAddr:     cfg.LocalAddr,
			Timeout:       timeout,
			Guard:         cfg.Guard,
			Control:       cfg.Control,
			PacketControl: cfg.PacketControl,
			Resolver:      cfg.Resolver,
		})
		if err != nil {
			return nil, err
		}
		baseDialer = dd
	}

	serverName := strings.TrimSpace(cfg.ServerName)
	if serverName == "" && net.ParseIP(host) == nil {
		serverName = host
	}

	hostHeader := strings.TrimSpace(cfg.HostHeader)
	if hostHeader == "" {
		if serverName != "" {
			hostHeader = serverName
		} else {
			hostHeader = host
		}
	}

	var hdrCopy map[string]string
	if len(cfg.Headers) > 0 {
		hdrCopy = make(map[string]string, len(cfg.Headers))
		for k, v := range cfg.Headers {
			hdrCopy[k] = v
		}
	}

	var alpnCopy []string
	if len(cfg.ALPN) > 0 {
		alpnCopy = append([]string(nil), cfg.ALPN...)
	}

	return &Dialer{
		serverAddr:         addr,
		serverHost:         host,
		uuid:               uuidBytes,
		flow:               strings.TrimSpace(cfg.Flow),
		tlsEnabled:         cfg.TLS,
		serverName:         serverName,
		alpn:               alpnCopy,
		insecureSkipVerify: cfg.InsecureSkipVerify,
		transport:          tr,
		path:               cfg.Path,
		hostHeader:         hostHeader,
		headers:            hdrCopy,
		timeout:            timeout,
		baseDialer:         baseDialer,
	}, nil
}

// NewFromSpec constructs a VLESS Dialer from a transport.Spec.
func NewFromSpec(spec transport.Spec) (*Dialer, error) {
	return New(Config{
		Addr:               spec.Addr,
		UUID:               spec.UUID,
		Flow:               spec.Flow,
		TLS:                spec.TLS,
		ServerName:         spec.ServerName,
		ALPN:               spec.ALPN,
		InsecureSkipVerify: spec.InsecureSkipVerify,
		Transport:          spec.Transport,
		Path:               spec.Path,
		HostHeader:         spec.HostHeader,
		Headers:            spec.Headers,
		LocalAddr:          spec.LocalAddr,
		Timeout:            spec.Timeout,
		Guard:              spec.Guard,
		Control:            spec.Control,
		PacketControl:      spec.PacketControl,
		Resolver:           spec.Resolver,
		BaseDialer:         spec.BaseDialer,
	})
}

// Register registers the "vless" transport factory on reg.
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	reg.Register("vless", func(spec transport.Spec) (transport.Dialer, error) {
		return NewFromSpec(spec)
	})
}

func parseUUID(raw string) ([16]byte, error) {
	var out [16]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "-", "")
	if len(cleaned) != 32 {
		return out, fmt.Errorf("vless: invalid UUID %q", raw)
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("vless: invalid UUID %q", raw)
	}
	copy(out[:], b)
	return out, nil
}

// DialContext connects to the VLESS server and opens a TCP or UDP tunnel to addr.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && d.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}

	if d.transport == "splithttp" {
		return d.dialSplitHTTPTunnel(ctx, nil, network, addr)
	}

	conn, err := d.baseDialer.DialContext(ctx, "tcp", d.serverAddr)
	if err != nil {
		return nil, fmt.Errorf("vless: dial server %s: %w", d.serverAddr, err)
	}

	out, err := d.DialOnConn(ctx, conn, network, addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// DialPacket establishes a VLESS UDP association and returns a net.PacketConn.
func (d *Dialer) DialPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && d.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}

	target := addr
	if strings.TrimSpace(target) == "" {
		target = "0.0.0.0:0"
	}
	targetAddr, err := parseTargetNetAddr(target)
	if err != nil {
		return nil, err
	}

	var stream net.Conn
	if d.transport == "splithttp" {
		stream, err = d.openSplitHTTPStream(ctx, nil)
		if err != nil {
			return nil, err
		}
		if err := d.writeRequestHeader(ctx, stream, cmdUDP, target); err != nil {
			_ = stream.Close()
			return nil, err
		}
	} else {
		raw, err := d.baseDialer.DialContext(ctx, "tcp", d.serverAddr)
		if err != nil {
			return nil, fmt.Errorf("vless: dial server %s: %w", d.serverAddr, err)
		}
		stream, err = d.wrapStreamAndWriteHeader(ctx, raw, cmdUDP, target)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
	}

	return newPacketConn(stream, targetAddr), nil
}

// DialOnConn layers VLESS (plus optional TLS, WebSocket, or SplitHTTP) over an existing conn.
func (d *Dialer) DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("vless: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if d.transport == "splithttp" {
		return d.dialSplitHTTPTunnel(ctx, conn, network, addr)
	}

	netLower := strings.ToLower(strings.TrimSpace(network))
	switch netLower {
	case "tcp", "tcp4", "tcp6":
		stream, err := d.wrapStreamAndWriteHeader(ctx, conn, cmdTCP, addr)
		if err != nil {
			return nil, err
		}
		return newVlessConn(stream), nil
	case "udp", "udp4", "udp6":
		targetAddr, err := parseTargetNetAddr(addr)
		if err != nil {
			return nil, err
		}
		stream, err := d.wrapStreamAndWriteHeader(ctx, conn, cmdUDP, addr)
		if err != nil {
			return nil, err
		}
		return &udpRelayConn{
			PacketConn: newPacketConn(stream, targetAddr),
			target:     targetAddr,
		}, nil
	default:
		return nil, fmt.Errorf("vless: unsupported network %q", network)
	}
}

func (d *Dialer) dialSplitHTTPTunnel(ctx context.Context, preConn net.Conn, network, addr string) (net.Conn, error) {
	netLower := strings.ToLower(strings.TrimSpace(network))
	var cmd byte
	switch netLower {
	case "tcp", "tcp4", "tcp6":
		cmd = cmdTCP
	case "udp", "udp4", "udp6":
		cmd = cmdUDP
	default:
		return nil, fmt.Errorf("vless: unsupported network %q", network)
	}

	stream, err := d.openSplitHTTPStream(ctx, preConn)
	if err != nil {
		return nil, err
	}
	if err := d.writeRequestHeader(ctx, stream, cmd, addr); err != nil {
		_ = stream.Close()
		return nil, err
	}

	if cmd == cmdUDP {
		targetAddr, err := parseTargetNetAddr(addr)
		if err != nil {
			_ = stream.Close()
			return nil, err
		}
		return &udpRelayConn{
			PacketConn: newPacketConn(stream, targetAddr),
			target:     targetAddr,
		}, nil
	}
	return newVlessConn(stream), nil
}

func (d *Dialer) wrapStreamAndWriteHeader(ctx context.Context, conn net.Conn, cmd byte, addr string) (net.Conn, error) {
	cur := conn

	if d.tlsEnabled {
		tlsCfg := &tls.Config{
			ServerName:         d.serverName,
			NextProtos:         d.alpn,
			InsecureSkipVerify: d.insecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		}
		tlsConn := tls.Client(cur, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("vless: tls handshake: %w", err)
		}
		cur = tlsConn
	}

	if d.transport == "ws" {
		wsConn, err := ws.Upgrade(ctx, cur, d.hostHeader, d.path, d.headers)
		if err != nil {
			return nil, fmt.Errorf("vless: websocket upgrade: %w", err)
		}
		cur = wsConn
	}

	if err := d.writeRequestHeader(ctx, cur, cmd, addr); err != nil {
		return nil, err
	}
	return cur, nil
}

func (d *Dialer) writeRequestHeader(ctx context.Context, conn net.Conn, cmd byte, addr string) error {
	hdr, err := d.encodeRequestHeader(cmd, addr)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}
	if _, err := conn.Write(hdr); err != nil {
		return fmt.Errorf("vless: write request header: %w", err)
	}
	return nil
}

func (d *Dialer) encodeRequestHeader(cmd byte, addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("vless: invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("vless: invalid target port in %q", addr)
	}

	// [version=0x00][16-byte UUID][addonsLen=0x00][cmd][2B BE port][atyp][addr]
	buf := make([]byte, 0, 1+16+1+1+2+1+len(host)+1)
	buf = append(buf, vlessVersion)
	buf = append(buf, d.uuid[:]...)
	buf = append(buf, 0x00, cmd)

	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	buf = append(buf, portBuf[:]...)

	if parsed, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if parsed.Is4() {
			ip4 := parsed.As4()
			buf = append(buf, atypIPv4)
			buf = append(buf, ip4[:]...)
			return buf, nil
		}
		ip6 := parsed.As16()
		buf = append(buf, atypIPv6)
		buf = append(buf, ip6[:]...)
		return buf, nil
	}

	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("vless: invalid domain length for %q", host)
	}
	buf = append(buf, atypDomain, byte(len(host)))
	buf = append(buf, host...)
	return buf, nil
}

func readResponseHeader(r io.Reader) error {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return fmt.Errorf("vless: read response header: %w", err)
	}
	if hdr[0] != vlessVersion {
		return fmt.Errorf("vless: unsupported response version 0x%x", hdr[0])
	}
	if hdr[1] > 0 {
		addons := make([]byte, int(hdr[1]))
		if _, err := io.ReadFull(r, addons); err != nil {
			return fmt.Errorf("vless: read response addons: %w", err)
		}
	}
	return nil
}

type vlessConn struct {
	net.Conn
	readMu   sync.Mutex
	respRead bool
}

func newVlessConn(conn net.Conn) *vlessConn {
	return &vlessConn{Conn: conn}
}

func (c *vlessConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if !c.respRead {
		if err := readResponseHeader(c.Conn); err != nil {
			return 0, err
		}
		c.respRead = true
	}
	return c.Conn.Read(p)
}

type vlessPacketConn struct {
	conn     net.Conn
	br       *bufio.Reader
	target   net.Addr
	readMu   sync.Mutex
	respRead bool
	writeMu  sync.Mutex
}

func newPacketConn(conn net.Conn, target net.Addr) *vlessPacketConn {
	return &vlessPacketConn{
		conn:   conn,
		br:     bufio.NewReader(conn),
		target: target,
	}
}

func (p *vlessPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()

	if !p.respRead {
		if err := readResponseHeader(p.br); err != nil {
			return 0, nil, err
		}
		p.respRead = true
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(p.br, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	plen := int(binary.BigEndian.Uint16(lenBuf[:]))

	payload := make([]byte, plen)
	if plen > 0 {
		if _, err := io.ReadFull(p.br, payload); err != nil {
			return 0, nil, err
		}
	}

	n := copy(buf, payload)
	if n < len(payload) {
		return n, p.target, io.ErrShortBuffer
	}
	return n, p.target, nil
}

func (p *vlessPacketConn) WriteTo(data []byte, _ net.Addr) (int, error) {
	if len(data) > 65535 {
		return 0, errors.New("vless: udp payload exceeds 65535 bytes")
	}

	frame := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(data)))
	copy(frame[2:], data)

	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if _, err := p.conn.Write(frame); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (p *vlessPacketConn) Close() error                       { return p.conn.Close() }
func (p *vlessPacketConn) LocalAddr() net.Addr                { return p.conn.LocalAddr() }
func (p *vlessPacketConn) SetDeadline(t time.Time) error      { return p.conn.SetDeadline(t) }
func (p *vlessPacketConn) SetReadDeadline(t time.Time) error  { return p.conn.SetReadDeadline(t) }
func (p *vlessPacketConn) SetWriteDeadline(t time.Time) error { return p.conn.SetWriteDeadline(t) }

// splitHTTPConn implements a POST/GET HTTP streaming carrier for VLESS.
type splitHTTPConn struct {
	client    *http.Client
	url       string
	host      string
	headers   map[string]string
	streamCtx context.Context
	cancel    context.CancelFunc

	pw       *io.PipeWriter
	postErr  chan error
	writeMu  sync.Mutex

	readMu   sync.Mutex
	getBody  io.ReadCloser

	closeOnce sync.Once
}

func (d *Dialer) openSplitHTTPStream(_ context.Context, preConn net.Conn) (net.Conn, error) {
	var sid [16]byte
	if _, err := io.ReadFull(rand.Reader, sid[:]); err != nil {
		return nil, fmt.Errorf("vless: generate splithttp session id: %w", err)
	}
	sessionID := hex.EncodeToString(sid[:])

	basePath := strings.TrimRight(d.path, "/")
	if basePath == "" {
		basePath = ""
	} else if !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}

	scheme := "http"
	if d.tlsEnabled {
		scheme = "https"
	}
	streamURL := fmt.Sprintf("%s://%s%s/%s", scheme, d.serverAddr, basePath, sessionID)

	var preOnce sync.Once
	dialFn := func(ctx context.Context, network, _ string) (net.Conn, error) {
		if preConn != nil {
			var used net.Conn
			preOnce.Do(func() {
				used = preConn
			})
			if used != nil {
				return used, nil
			}
		}
		return d.baseDialer.DialContext(ctx, network, d.serverAddr)
	}

	tr := &http.Transport{
		DialContext: dialFn,
	}
	if d.tlsEnabled {
		tr.TLSClientConfig = &tls.Config{
			ServerName:         d.serverName,
			NextProtos:         d.alpn,
			InsecureSkipVerify: d.insecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		}
	}

	streamCtx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()

	sc := &splitHTTPConn{
		client:    &http.Client{Transport: tr},
		url:       streamURL,
		host:      d.hostHeader,
		headers:   d.headers,
		streamCtx: streamCtx,
		cancel:    cancel,
		pw:        pw,
		postErr:   make(chan error, 1),
	}

	postReq, err := http.NewRequestWithContext(streamCtx, http.MethodPost, streamURL, pr)
	if err != nil {
		cancel()
		_ = pr.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("vless: splithttp POST request: %w", err)
	}
	postReq.Host = d.hostHeader
	for k, v := range d.headers {
		postReq.Header.Set(k, v)
	}

	go func() {
		resp, err := sc.client.Do(postReq)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		sc.postErr <- err
	}()

	return sc, nil
}

func (s *splitHTTPConn) ensureGetBody() (io.ReadCloser, error) {
	if s.getBody != nil {
		return s.getBody, nil
	}
	getReq, err := http.NewRequestWithContext(s.streamCtx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	getReq.Host = s.host
	for k, v := range s.headers {
		getReq.Header.Set(k, v)
	}
	resp, err := s.client.Do(getReq)
	if err != nil {
		return nil, fmt.Errorf("vless: splithttp GET: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("vless: splithttp GET status %d", resp.StatusCode)
	}
	s.getBody = resp.Body
	return s.getBody, nil
}

func (s *splitHTTPConn) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	body, err := s.ensureGetBody()
	if err != nil {
		return 0, err
	}
	return body.Read(p)
}

func (s *splitHTTPConn) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.pw.Write(p)
}

func (s *splitHTTPConn) Close() error {
	s.closeOnce.Do(func() {
		_ = s.pw.Close()
		s.cancel()
		s.readMu.Lock()
		if s.getBody != nil {
			_ = s.getBody.Close()
		}
		s.readMu.Unlock()
		if tr, ok := s.client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	})
	return nil
}

func (s *splitHTTPConn) LocalAddr() net.Addr                { return dummyAddr("splithttp-local") }
func (s *splitHTTPConn) RemoteAddr() net.Addr               { return dummyAddr(s.url) }
func (s *splitHTTPConn) SetDeadline(time.Time) error      { return nil }
func (s *splitHTTPConn) SetReadDeadline(time.Time) error  { return nil }
func (s *splitHTTPConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr string

func (d dummyAddr) Network() string { return "tcp" }
func (d dummyAddr) String() string  { return string(d) }

type domainAddr string

func (d domainAddr) Network() string { return "udp" }
func (d domainAddr) String() string  { return string(d) }

type udpRelayConn struct {
	net.PacketConn
	target net.Addr
}

func (u *udpRelayConn) Read(p []byte) (int, error) {
	n, _, err := u.PacketConn.ReadFrom(p)
	return n, err
}

func (u *udpRelayConn) Write(p []byte) (int, error) {
	return u.PacketConn.WriteTo(p, u.target)
}

func (u *udpRelayConn) RemoteAddr() net.Addr {
	return u.target
}

func parseTargetNetAddr(addr string) (net.Addr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("vless: invalid udp target %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("vless: invalid udp target port %q", addr)
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	return domainAddr(addr), nil
}
