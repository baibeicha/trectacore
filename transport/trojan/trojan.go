// Package trojan implements an outbound Trojan proxy transport supporting
// Trojan-over-TLS, optional WebSocket framing, UDP-over-TLS packet relay,
// and DialOnConn chaining.
package trojan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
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
	cmdConnect      byte = 0x01
	cmdUDPAssociate byte = 0x03

	atypIPv4   byte = 0x01
	atypDomain byte = 0x03
	atypIPv6   byte = 0x04

	defaultTimeout = 10 * time.Second
)

// Config configures a Trojan Dialer.
type Config struct {
	Addr               string
	Password           string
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

// Dialer establishes outbound TCP and UDP connections through a Trojan server.
type Dialer struct {
	serverAddr         string
	serverHost         string
	keyHex             string
	tlsEnabled         bool
	serverName         string
	alpn               []string
	insecureSkipVerify bool
	transport          string
	wsPath             string
	wsHost             string
	wsHeaders          map[string]string
	timeout            time.Duration
	baseDialer         transport.Dialer
}

// New creates a Trojan Dialer from cfg.
func New(cfg Config) (*Dialer, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		return nil, errors.New("trojan: empty server address")
	}
	if cfg.Password == "" {
		return nil, errors.New("trojan: empty password")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "443")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("trojan: invalid server address %q: %w", cfg.Addr, err)
	}

	tr := strings.ToLower(strings.TrimSpace(cfg.Transport))
	if tr != "" && tr != "tcp" && tr != "ws" {
		return nil, fmt.Errorf("trojan: unsupported transport %q", cfg.Transport)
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

	sum := sha256.Sum224([]byte(cfg.Password))
	keyHex := fmt.Sprintf("%x", sum)

	serverName := strings.TrimSpace(cfg.ServerName)
	if serverName == "" && net.ParseIP(host) == nil {
		serverName = host
	}

	wsHost := strings.TrimSpace(cfg.HostHeader)
	if wsHost == "" {
		if serverName != "" {
			wsHost = serverName
		} else {
			wsHost = host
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
		keyHex:             keyHex,
		tlsEnabled:         cfg.TLS,
		serverName:         serverName,
		alpn:               alpnCopy,
		insecureSkipVerify: cfg.InsecureSkipVerify,
		transport:          tr,
		wsPath:             cfg.Path,
		wsHost:             wsHost,
		wsHeaders:          hdrCopy,
		timeout:            timeout,
		baseDialer:         baseDialer,
	}, nil
}

// NewFromSpec constructs a Trojan Dialer from a transport.Spec.
func NewFromSpec(spec transport.Spec) (*Dialer, error) {
	return New(Config{
		Addr:               spec.Addr,
		Password:           spec.Password,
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

// Register registers the "trojan" transport factory on reg.
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	reg.Register("trojan", func(spec transport.Spec) (transport.Dialer, error) {
		return NewFromSpec(spec)
	})
}

// DialContext connects to the Trojan server and opens a TCP or UDP tunnel to addr.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && d.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}

	conn, err := d.baseDialer.DialContext(ctx, "tcp", d.serverAddr)
	if err != nil {
		return nil, fmt.Errorf("trojan: dial server %s: %w", d.serverAddr, err)
	}

	out, err := d.DialOnConn(ctx, conn, network, addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// DialPacket establishes a Trojan UDP-over-TLS association and returns a net.PacketConn.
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

	conn, err := d.baseDialer.DialContext(ctx, "tcp", d.serverAddr)
	if err != nil {
		return nil, fmt.Errorf("trojan: dial server %s: %w", d.serverAddr, err)
	}

	wrapped, err := d.wrapAndHandshake(ctx, conn, cmdUDPAssociate, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	return newPacketConn(wrapped), nil
}

// DialOnConn layers Trojan (plus optional TLS and WebSocket) over an existing conn.
func (d *Dialer) DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("trojan: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	netLower := strings.ToLower(strings.TrimSpace(network))
	switch netLower {
	case "tcp", "tcp4", "tcp6":
		return d.wrapAndHandshake(ctx, conn, cmdConnect, addr)
	case "udp", "udp4", "udp6":
		targetAddr, err := parseTargetNetAddr(addr)
		if err != nil {
			return nil, err
		}
		wrapped, err := d.wrapAndHandshake(ctx, conn, cmdUDPAssociate, addr)
		if err != nil {
			return nil, err
		}
		return &udpRelayConn{
			PacketConn: newPacketConn(wrapped),
			target:     targetAddr,
		}, nil
	default:
		return nil, fmt.Errorf("trojan: unsupported network %q", network)
	}
}

func (d *Dialer) wrapAndHandshake(ctx context.Context, conn net.Conn, cmd byte, addr string) (net.Conn, error) {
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
			return nil, fmt.Errorf("trojan: tls handshake: %w", err)
		}
		cur = tlsConn
	}

	if d.transport == "ws" {
		wsConn, err := ws.Upgrade(ctx, cur, d.wsHost, d.wsPath, d.wsHeaders)
		if err != nil {
			return nil, fmt.Errorf("trojan: websocket upgrade: %w", err)
		}
		cur = wsConn
	}

	encodedAddr, err := encodeSocks5Addr(addr)
	if err != nil {
		return nil, err
	}

	// Trojan header: 56-byte hex SHA224(password) + "\r\n" + cmd + ATYP/Addr/Port + "\r\n"
	pkt := make([]byte, 0, len(d.keyHex)+2+1+len(encodedAddr)+2)
	pkt = append(pkt, d.keyHex...)
	pkt = append(pkt, '\r', '\n', cmd)
	pkt = append(pkt, encodedAddr...)
	pkt = append(pkt, '\r', '\n')

	if deadline, ok := ctx.Deadline(); ok {
		_ = cur.SetWriteDeadline(deadline)
		defer func() { _ = cur.SetWriteDeadline(time.Time{}) }()
	}
	if _, err := cur.Write(pkt); err != nil {
		return nil, fmt.Errorf("trojan: write request header: %w", err)
	}

	return cur, nil
}

func encodeSocks5Addr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("trojan: invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("trojan: invalid target port in %q", addr)
	}

	if parsed, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if parsed.Is4() {
			ip4 := parsed.As4()
			out := make([]byte, 1+4+2)
			out[0] = atypIPv4
			copy(out[1:5], ip4[:])
			binary.BigEndian.PutUint16(out[5:7], uint16(port))
			return out, nil
		}
		ip6 := parsed.As16()
		out := make([]byte, 1+16+2)
		out[0] = atypIPv6
		copy(out[1:17], ip6[:])
		binary.BigEndian.PutUint16(out[17:19], uint16(port))
		return out, nil
	}

	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("trojan: invalid domain length for %q", host)
	}
	out := make([]byte, 1+1+len(host)+2)
	out[0] = atypDomain
	out[1] = byte(len(host))
	copy(out[2:2+len(host)], host)
	binary.BigEndian.PutUint16(out[2+len(host):], uint16(port))
	return out, nil
}

type trojanPacketConn struct {
	conn    net.Conn
	br      *bufio.Reader
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func newPacketConn(conn net.Conn) *trojanPacketConn {
	return &trojanPacketConn{
		conn: conn,
		br:   bufio.NewReader(conn),
	}
}

func (p *trojanPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()

	srcAddr, err := readSocks5Addr(p.br)
	if err != nil {
		return 0, nil, err
	}

	var lenCRLF [4]byte
	if _, err := io.ReadFull(p.br, lenCRLF[:]); err != nil {
		return 0, nil, err
	}
	if lenCRLF[2] != '\r' || lenCRLF[3] != '\n' {
		return 0, nil, errors.New("trojan: invalid udp packet CRLF")
	}
	plen := int(binary.BigEndian.Uint16(lenCRLF[:2]))

	payload := make([]byte, plen)
	if plen > 0 {
		if _, err := io.ReadFull(p.br, payload); err != nil {
			return 0, nil, err
		}
	}

	n := copy(buf, payload)
	if n < len(payload) {
		return n, srcAddr, io.ErrShortBuffer
	}
	return n, srcAddr, nil
}

func (p *trojanPacketConn) WriteTo(data []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("trojan: nil destination address")
	}
	if len(data) > 65535 {
		return 0, errors.New("trojan: udp payload exceeds 65535 bytes")
	}

	encodedAddr, err := encodeSocks5Addr(addr.String())
	if err != nil {
		return 0, err
	}

	frame := make([]byte, 0, len(encodedAddr)+4+len(data))
	frame = append(frame, encodedAddr...)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(data)))
	frame = append(frame, lenBuf[:]...)
	frame = append(frame, '\r', '\n')
	frame = append(frame, data...)

	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if _, err := p.conn.Write(frame); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (p *trojanPacketConn) Close() error                       { return p.conn.Close() }
func (p *trojanPacketConn) LocalAddr() net.Addr                { return p.conn.LocalAddr() }
func (p *trojanPacketConn) SetDeadline(t time.Time) error      { return p.conn.SetDeadline(t) }
func (p *trojanPacketConn) SetReadDeadline(t time.Time) error  { return p.conn.SetReadDeadline(t) }
func (p *trojanPacketConn) SetWriteDeadline(t time.Time) error { return p.conn.SetWriteDeadline(t) }

func readSocks5Addr(r io.Reader) (net.Addr, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return nil, err
	}
	switch atyp[0] {
	case atypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return nil, err
		}
		return &net.UDPAddr{
			IP:   net.IP(append([]byte(nil), buf[:4]...)),
			Port: int(binary.BigEndian.Uint16(buf[4:6])),
		}, nil
	case atypIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return nil, err
		}
		return &net.UDPAddr{
			IP:   net.IP(append([]byte(nil), buf[:16]...)),
			Port: int(binary.BigEndian.Uint16(buf[16:18])),
		}, nil
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		host := string(buf[:l[0]])
		port := binary.BigEndian.Uint16(buf[l[0]:])
		return domainAddr(net.JoinHostPort(host, strconv.Itoa(int(port)))), nil
	default:
		return nil, fmt.Errorf("trojan: unsupported atyp 0x%x", atyp[0])
	}
}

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
		return nil, fmt.Errorf("trojan: invalid udp target %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("trojan: invalid udp target port %q", addr)
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	return domainAddr(addr), nil
}
