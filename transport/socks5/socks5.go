// Package socks5 implements an outbound SOCKS5 (RFC 1928 / RFC 1929)
// transport.Dialer supporting NO AUTH, USER/PASS, CONNECT, UDP ASSOCIATE,
// and DialOnConn chaining.
package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
)

const (
	socksVersion = 0x05

	authNone         = 0x00
	authUserPass     = 0x02
	authNoAcceptable = 0xFF
	userPassVersion  = 0x01

	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	defaultTimeout = 10 * time.Second
)

// Config configures a SOCKS5 Dialer.
type Config struct {
	Addr      string
	Username  string
	Password  string
	LocalAddr string
	Timeout   time.Duration
	Guard     *ssrf.Guard
	Dialer    transport.Dialer
}

// Dialer establishes outbound TCP and UDP connections through a SOCKS5 proxy.
type Dialer struct {
	proxyAddr  string
	username   string
	password   string
	timeout    time.Duration
	baseDialer transport.Dialer
}

var _ transport.PacketDialer = (*Dialer)(nil)

// New creates a SOCKS5 Dialer from cfg.
func New(cfg Config) (*Dialer, error) {
	rawAddr := strings.TrimSpace(cfg.Addr)
	if rawAddr == "" {
		return nil, errors.New("socks5: empty proxy address")
	}

	username := cfg.Username
	password := cfg.Password
	proxyAddr := rawAddr

	if strings.Contains(rawAddr, "://") {
		u, err := url.Parse(rawAddr)
		if err != nil {
			return nil, fmt.Errorf("socks5: invalid proxy url %q: %w", rawAddr, err)
		}
		if !strings.EqualFold(u.Scheme, "socks5") && !strings.EqualFold(u.Scheme, "socks5h") {
			return nil, fmt.Errorf("socks5: unsupported scheme %q", u.Scheme)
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
		proxyAddr = ensurePort(u.Host, "1080")
	} else {
		proxyAddr = ensurePort(proxyAddr, "1080")
	}

	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		return nil, fmt.Errorf("socks5: invalid proxy address %q: %w", proxyAddr, err)
	}
	if len(username) > 255 || len(password) > 255 {
		return nil, errors.New("socks5: username/password exceeds 255 bytes")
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

	return &Dialer{
		proxyAddr:  proxyAddr,
		username:   username,
		password:   password,
		timeout:    timeout,
		baseDialer: baseDialer,
	}, nil
}

// NewFromSpec constructs a SOCKS5 Dialer from a transport.Spec.
func NewFromSpec(spec transport.Spec) (*Dialer, error) {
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
		LocalAddr: spec.LocalAddr,
		Timeout:   spec.Timeout,
		Guard:     spec.Guard,
		Dialer:    baseDialer,
	})
}

// Register registers the "socks5" transport factory on reg.
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	reg.Register("socks5", func(spec transport.Spec) (transport.Dialer, error) {
		return NewFromSpec(spec)
	})
}

// DialContext connects to the SOCKS5 proxy and establishes a TCP tunnel or UDP relay to addr.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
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
		return nil, fmt.Errorf("socks5: dial proxy %s: %w", d.proxyAddr, err)
	}

	out, err := d.DialOnConn(ctx, conn, network, addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// DialOnConn performs SOCKS5 handshake and CONNECT (for TCP) or UDP ASSOCIATE (for UDP)
// over an existing proxy connection.
func (d *Dialer) DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("socks5: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	if err := d.handshake(conn); err != nil {
		return nil, err
	}

	netLower := strings.ToLower(strings.TrimSpace(network))
	switch netLower {
	case "tcp", "tcp4", "tcp6":
		if _, err := sendCommand(conn, cmdConnect, addr); err != nil {
			return nil, err
		}
		return conn, nil
	case "udp", "udp4", "udp6":
		pc, err := d.startUDPAssociateOnConn(ctx, conn)
		if err != nil {
			return nil, err
		}
		targetAddr, err := parseUDPRelayTarget(addr)
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		return &udpRelayConn{
			PacketConn: pc,
			target:     targetAddr,
		}, nil
	default:
		return nil, fmt.Errorf("socks5: unsupported network %q", network)
	}
}

// DialPacket implements transport.PacketDialer by opening a SOCKS5 UDP association.
func (d *Dialer) DialPacket(ctx context.Context, _ string) (net.PacketConn, error) {
	return d.UDPAssociate(ctx)
}

// UDPAssociate opens a SOCKS5 UDP association and returns a PacketConn that
// frames outgoing packets and unframes incoming packets per RFC 1928.
func (d *Dialer) UDPAssociate(ctx context.Context) (net.PacketConn, error) {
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
		return nil, fmt.Errorf("socks5: dial proxy %s: %w", d.proxyAddr, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := d.handshake(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})

	pc, err := d.startUDPAssociateOnConn(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return pc, nil
}

func (d *Dialer) startUDPAssociateOnConn(ctx context.Context, ctrlConn net.Conn) (net.PacketConn, error) {
	bndAddr, err := sendCommand(ctrlConn, cmdUDPAssociate, "0.0.0.0:0")
	if err != nil {
		return nil, err
	}

	relayAddr := resolveRelayAddr(bndAddr, ctrlConn.RemoteAddr())
	udpConn, err := d.baseDialer.DialContext(ctx, "udp", relayAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: dial udp relay %s: %w", relayAddr, err)
	}

	return &socksPacketConn{
		ctrlConn: ctrlConn,
		udpConn:  udpConn,
	}, nil
}

func (d *Dialer) handshake(conn net.Conn) error {
	methods := []byte{authNone}
	if d.username != "" || d.password != "" {
		methods = []byte{authNone, authUserPass}
	}

	req := make([]byte, 2+len(methods))
	req[0] = socksVersion
	req[1] = byte(len(methods))
	copy(req[2:], methods)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5: write greeting: %w", err)
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5: read greeting response: %w", err)
	}
	if resp[0] != socksVersion {
		return fmt.Errorf("socks5: unexpected version %d", resp[0])
	}

	switch resp[1] {
	case authNone:
		return nil
	case authUserPass:
		if d.username == "" && d.password == "" {
			return errors.New("socks5: server requires username/password auth")
		}
		return d.authenticateUserPass(conn)
	case authNoAcceptable:
		return errors.New("socks5: no acceptable authentication methods")
	default:
		return fmt.Errorf("socks5: unsupported auth method %d", resp[1])
	}
}

func (d *Dialer) authenticateUserPass(conn net.Conn) error {
	req := make([]byte, 0, 3+len(d.username)+len(d.password))
	req = append(req, userPassVersion, byte(len(d.username)))
	req = append(req, d.username...)
	req = append(req, byte(len(d.password)))
	req = append(req, d.password...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5: write auth: %w", err)
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5: read auth response: %w", err)
	}
	if resp[0] != userPassVersion || resp[1] != 0x00 {
		return fmt.Errorf("socks5: authentication failed (status %d)", resp[1])
	}
	return nil
}

func sendCommand(conn net.Conn, cmd byte, addr string) (string, error) {
	encodedAddr, err := encodeSocksAddr(addr)
	if err != nil {
		return "", err
	}

	req := make([]byte, 3+len(encodedAddr))
	req[0] = socksVersion
	req[1] = cmd
	req[2] = 0x00
	copy(req[3:], encodedAddr)

	if _, err := conn.Write(req); err != nil {
		return "", fmt.Errorf("socks5: write request: %w", err)
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return "", fmt.Errorf("socks5: read reply header: %w", err)
	}
	if head[0] != socksVersion {
		return "", fmt.Errorf("socks5: unexpected reply version %d", head[0])
	}
	if head[1] != 0x00 {
		return "", fmt.Errorf("socks5: request failed with reply code %d", head[1])
	}

	bndAddr, err := readSocksAddr(conn, head[3])
	if err != nil {
		return "", err
	}
	return bndAddr, nil
}

func encodeSocksAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid address %q: %w", addr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 0 || portNum > 65535 {
		return nil, fmt.Errorf("socks5: invalid port in %q", addr)
	}

	var out []byte
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b := ip.As4()
			out = make([]byte, 1+4+2)
			out[0] = atypIPv4
			copy(out[1:5], b[:])
		} else {
			b := ip.As16()
			out = make([]byte, 1+16+2)
			out[0] = atypIPv6
			copy(out[1:17], b[:])
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("socks5: invalid domain length for %q", host)
		}
		out = make([]byte, 1+1+len(host)+2)
		out[0] = atypDomain
		out[1] = byte(len(host))
		copy(out[2:2+len(host)], host)
	}
	binary.BigEndian.PutUint16(out[len(out)-2:], uint16(portNum))
	return out, nil
}

func readSocksAddr(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case atypIPv4:
		var buf [4]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		host = netip.AddrFrom4(buf).String()
	case atypIPv6:
		var buf [16]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		host = netip.AddrFrom16(buf).String()
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", err
		}
		dom := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", err
		}
		host = string(dom)
	default:
		return "", fmt.Errorf("socks5: unknown address type %d", atyp)
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func resolveRelayAddr(bndAddr string, ctrlRemote net.Addr) string {
	host, port, err := net.SplitHostPort(bndAddr)
	if err != nil {
		return bndAddr
	}
	ip, err := netip.ParseAddr(host)
	if err == nil && ip.IsUnspecified() && ctrlRemote != nil {
		if rHost, _, splitErr := net.SplitHostPort(ctrlRemote.String()); splitErr == nil {
			return net.JoinHostPort(rHost, port)
		}
	}
	return bndAddr
}

type socksPacketConn struct {
	ctrlConn net.Conn
	udpConn  net.Conn

	closeOnce sync.Once
}

func (c *socksPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, 65535)
	n, err := c.udpConn.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	srcAddr, payload, err := decodeUDPPacket(buf[:n])
	if err != nil {
		return 0, nil, err
	}
	copied := copy(p, payload)
	return copied, srcAddr, nil
}

func (c *socksPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("socks5: nil destination address")
	}
	encodedAddr, err := encodeSocksAddr(addr.String())
	if err != nil {
		return 0, err
	}
	pkt := make([]byte, 3+len(encodedAddr)+len(p))
	// RSV (2 bytes = 0x0000), FRAG (1 byte = 0x00)
	copy(pkt[3:], encodedAddr)
	copy(pkt[3+len(encodedAddr):], p)

	if _, err := c.udpConn.Write(pkt); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksPacketConn) Close() error {
	var err1, err2 error
	c.closeOnce.Do(func() {
		err1 = c.udpConn.Close()
		err2 = c.ctrlConn.Close()
	})
	if err1 != nil {
		return err1
	}
	return err2
}

func (c *socksPacketConn) LocalAddr() net.Addr {
	return c.udpConn.LocalAddr()
}

func (c *socksPacketConn) SetDeadline(t time.Time) error {
	return c.udpConn.SetDeadline(t)
}

func (c *socksPacketConn) SetReadDeadline(t time.Time) error {
	return c.udpConn.SetReadDeadline(t)
}

func (c *socksPacketConn) SetWriteDeadline(t time.Time) error {
	return c.udpConn.SetWriteDeadline(t)
}

func decodeUDPPacket(pkt []byte) (net.Addr, []byte, error) {
	if len(pkt) < 4 {
		return nil, nil, errors.New("socks5: short udp packet")
	}
	if pkt[2] != 0x00 {
		return nil, nil, errors.New("socks5: fragmented udp packets are not supported")
	}
	atyp := pkt[3]
	off := 4
	var host string
	switch atyp {
	case atypIPv4:
		if off+4+2 > len(pkt) {
			return nil, nil, errors.New("socks5: truncated ipv4 udp header")
		}
		var b [4]byte
		copy(b[:], pkt[off:off+4])
		host = netip.AddrFrom4(b).String()
		off += 4
	case atypIPv6:
		if off+16+2 > len(pkt) {
			return nil, nil, errors.New("socks5: truncated ipv6 udp header")
		}
		var b [16]byte
		copy(b[:], pkt[off:off+16])
		host = netip.AddrFrom16(b).String()
		off += 16
	case atypDomain:
		if off >= len(pkt) {
			return nil, nil, errors.New("socks5: truncated domain udp header")
		}
		dlen := int(pkt[off])
		off++
		if off+dlen+2 > len(pkt) {
			return nil, nil, errors.New("socks5: truncated domain udp header")
		}
		host = string(pkt[off : off+dlen])
		off += dlen
	default:
		return nil, nil, fmt.Errorf("socks5: unknown udp atyp %d", atyp)
	}
	port := int(binary.BigEndian.Uint16(pkt[off : off+2]))
	off += 2

	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, pkt[off:], nil
	}
	return domainAddr(net.JoinHostPort(host, strconv.Itoa(port))), pkt[off:], nil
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

func parseUDPRelayTarget(addr string) (net.Addr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid udp target %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("socks5: invalid udp target port %q", addr)
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	return domainAddr(addr), nil
}

func ensurePort(hostPort, defaultPort string) string {
	if _, _, err := net.SplitHostPort(hostPort); err == nil {
		return hostPort
	}
	return net.JoinHostPort(strings.Trim(hostPort, "[]"), defaultPort)
}
