// Package shadowsocks implements an outbound Shadowsocks SIP002 AEAD
// transport (aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305) supporting
// TCP (DialContext, DialOnConn) and UDP (DialPacket).
package shadowsocks

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	defaultTimeout = 10 * time.Second
	maxChunkSize   = 0x3FFF // 16383 bytes per SIP002 AEAD chunk
	nonceSize      = 12
	maxSalts       = 65536

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

var (
	subkeyInfo = []byte("ss-subkey")
	zeroNonce  = make([]byte, nonceSize)
)

type cipherSpec struct {
	keySize  int
	saltSize int
	newAEAD  func(key []byte) (cipher.AEAD, error)
}

var supportedCiphers = map[string]cipherSpec{
	"aes-128-gcm": {
		keySize:  16,
		saltSize: 16,
		newAEAD: func(key []byte) (cipher.AEAD, error) {
			block, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCM(block)
		},
	},
	"aes-256-gcm": {
		keySize:  32,
		saltSize: 32,
		newAEAD: func(key []byte) (cipher.AEAD, error) {
			block, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCM(block)
		},
	},
	"chacha20-ietf-poly1305": {
		keySize:  32,
		saltSize: 32,
		newAEAD:  chacha20poly1305.New,
	},
}

// Config configures a Shadowsocks AEAD Dialer.
type Config struct {
	Addr          string
	Method        string
	Password      string
	Timeout       time.Duration
	LocalAddr     string
	Guard         *ssrf.Guard
	Control       func(network, address string, c syscall.RawConn) error
	PacketControl func(network, address string, c syscall.RawConn) error
	Resolver      dns.Resolver
	BaseDialer    transport.Dialer
}

// Dialer establishes outbound TCP and UDP connections through a Shadowsocks AEAD server.
type Dialer struct {
	serverAddr    string
	method        string
	spec          cipherSpec
	masterKey     []byte
	timeout       time.Duration
	localAddr     string
	packetControl func(network, address string, c syscall.RawConn) error
	guard         *ssrf.Guard
	resolver      dns.Resolver
	baseDialer    transport.Dialer
	replay        *saltFilter
}

// New creates a Shadowsocks AEAD Dialer from cfg.
func New(cfg Config) (*Dialer, error) {
	addr := strings.TrimSpace(cfg.Addr)
	method := strings.ToLower(strings.TrimSpace(cfg.Method))
	password := cfg.Password

	if strings.Contains(addr, "://") {
		u, err := url.Parse(addr)
		if err != nil {
			return nil, fmt.Errorf("shadowsocks: invalid url %q: %w", addr, err)
		}
		if !strings.EqualFold(u.Scheme, "ss") && !strings.EqualFold(u.Scheme, "shadowsocks") {
			return nil, fmt.Errorf("shadowsocks: unsupported scheme %q", u.Scheme)
		}
		if u.User != nil {
			if p, ok := u.User.Password(); ok {
				if method == "" {
					method = strings.ToLower(u.User.Username())
				}
				if password == "" {
					password = p
				}
			} else if u.User.Username() != "" && (method == "" || password == "") {
				if raw, err := decodeBase64Flexible(u.User.Username()); err == nil {
					if m, p, ok := strings.Cut(string(raw), ":"); ok {
						if method == "" {
							method = strings.ToLower(m)
						}
						if password == "" {
							password = p
						}
					}
				}
			}
		}
		addr = u.Host
	}

	if addr == "" {
		return nil, errors.New("shadowsocks: empty server address")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("shadowsocks: invalid server address %q: %w", addr, err)
	}
	if method == "" {
		return nil, errors.New("shadowsocks: empty cipher method")
	}
	cspec, ok := supportedCiphers[method]
	if !ok {
		return nil, fmt.Errorf("shadowsocks: unsupported cipher method %q", method)
	}
	if password == "" {
		return nil, errors.New("shadowsocks: empty password")
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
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

	return &Dialer{
		serverAddr:    addr,
		method:        method,
		spec:          cspec,
		masterKey:     evpBytesToKey([]byte(password), cspec.keySize),
		timeout:       timeout,
		localAddr:     strings.TrimSpace(cfg.LocalAddr),
		packetControl: cfg.PacketControl,
		guard:         cfg.Guard,
		resolver:      cfg.Resolver,
		baseDialer:    baseDialer,
		replay:        newSaltFilter(maxSalts),
	}, nil
}

// NewFromSpec constructs a Shadowsocks Dialer from a transport.Spec.
func NewFromSpec(spec transport.Spec) (*Dialer, error) {
	return New(Config{
		Addr:          spec.Addr,
		Method:        spec.Method,
		Password:      spec.Password,
		Timeout:       spec.Timeout,
		LocalAddr:     spec.LocalAddr,
		Guard:         spec.Guard,
		Control:       spec.Control,
		PacketControl: spec.PacketControl,
		Resolver:      spec.Resolver,
		BaseDialer:    spec.BaseDialer,
	})
}

// Register registers "shadowsocks" and "ss" transport factories on reg.
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	factory := func(spec transport.Spec) (transport.Dialer, error) {
		return NewFromSpec(spec)
	}
	reg.Register("shadowsocks", factory)
	reg.Register("ss", factory)
}

// DialContext opens a Shadowsocks-encrypted TCP stream (or UDP-over-PacketConn wrapper) to addr.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("shadowsocks: unsupported network %q", network)
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && d.timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}

	conn, err := d.baseDialer.DialContext(dialCtx, "tcp", d.serverAddr)
	if err != nil {
		return nil, err
	}

	out, err := d.DialOnConn(dialCtx, conn, network, addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// DialOnConn wraps an existing proxy connection with Shadowsocks AEAD framing
// and writes the target address header.
func (d *Dialer) DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("shadowsocks: nil connection")
	}
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("shadowsocks: unsupported network %q", network)
	}

	targetHdr, err := encodeAddr(addr)
	if err != nil {
		return nil, err
	}

	sc := newStreamConn(conn, d.spec, d.masterKey, d.replay)
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetWriteDeadline(dl)
			defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
		}
	}
	if _, err := sc.Write(targetHdr); err != nil {
		return nil, err
	}
	return sc, nil
}

// DialPacket opens a UDP PacketConn that encrypts and relays datagrams through
// the Shadowsocks server using per-packet random salts and AEAD.
func (d *Dialer) DialPacket(ctx context.Context, _ string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	srvUDP, err := d.resolveServerUDP(ctx)
	if err != nil {
		return nil, err
	}

	laddr := ":0"
	if d.localAddr != "" {
		laddr = net.JoinHostPort(d.localAddr, "0")
	}
	ctrl := d.packetControl
	if ctrl == nil && d.guard != nil {
		ctrl = d.guard.DialerControl()
	}
	lc := net.ListenConfig{Control: ctrl}
	pc, err := lc.ListenPacket(ctx, "udp", laddr)
	if err != nil {
		return nil, err
	}

	return &packetConn{
		PacketConn: pc,
		serverAddr: srvUDP,
		spec:       d.spec,
		masterKey:  d.masterKey,
		replay:     d.replay,
	}, nil
}

func (d *Dialer) resolveServerUDP(ctx context.Context) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(d.serverAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	if d.resolver != nil {
		ips, err := d.resolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("shadowsocks: no addresses resolved for %q", host)
		}
		return &net.UDPAddr{IP: net.IP(ips[0].AsSlice()), Port: port}, nil
	}
	return net.ResolveUDPAddr("udp", d.serverAddr)
}

type streamConn struct {
	net.Conn
	spec      cipherSpec
	masterKey []byte
	replay    *saltFilter

	readMu   sync.Mutex
	readAEAD cipher.AEAD
	rNonce   [nonceSize]byte
	leftover []byte

	writeMu   sync.Mutex
	writeAEAD cipher.AEAD
	wNonce    [nonceSize]byte
	saltSent  bool
}

func newStreamConn(conn net.Conn, spec cipherSpec, masterKey []byte, replay *saltFilter) *streamConn {
	return &streamConn{
		Conn:      conn,
		spec:      spec,
		masterKey: masterKey,
		replay:    replay,
	}
}

func (c *streamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var prefix []byte
	if !c.saltSent {
		salt := make([]byte, c.spec.saltSize)
		if _, err := rand.Read(salt); err != nil {
			return 0, err
		}
		aead, err := deriveSubkeyAEAD(c.spec, c.masterKey, salt)
		if err != nil {
			return 0, err
		}
		c.writeAEAD = aead
		c.saltSent = true
		prefix = salt
	}

	if len(p) == 0 {
		if len(prefix) > 0 {
			_, err := c.Conn.Write(prefix)
			return 0, err
		}
		return 0, nil
	}

	total := 0
	var out bytes.Buffer
	if len(prefix) > 0 {
		out.Write(prefix)
	}

	overhead := c.writeAEAD.Overhead()
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunkSize {
			chunk = p[:maxChunkSize]
		}

		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(chunk)))
		encLen := c.writeAEAD.Seal(make([]byte, 0, 2+overhead), c.wNonce[:], lenBuf[:], nil)
		incrementNonce(&c.wNonce)
		out.Write(encLen)

		encPayload := c.writeAEAD.Seal(make([]byte, 0, len(chunk)+overhead), c.wNonce[:], chunk, nil)
		incrementNonce(&c.wNonce)
		out.Write(encPayload)

		total += len(chunk)
		p = p[len(chunk):]
	}

	if _, err := c.Conn.Write(out.Bytes()); err != nil {
		return 0, err
	}
	return total, nil
}

func (c *streamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.leftover) > 0 {
		n := copy(p, c.leftover)
		c.leftover = c.leftover[n:]
		return n, nil
	}

	if c.readAEAD == nil {
		salt := make([]byte, c.spec.saltSize)
		if _, err := io.ReadFull(c.Conn, salt); err != nil {
			return 0, err
		}
		if c.replay != nil && !c.replay.Add(salt) {
			return 0, errors.New("shadowsocks: duplicate salt detected")
		}
		aead, err := deriveSubkeyAEAD(c.spec, c.masterKey, salt)
		if err != nil {
			return 0, err
		}
		c.readAEAD = aead
	}

	overhead := c.readAEAD.Overhead()
	encLen := make([]byte, 2+overhead)
	if _, err := io.ReadFull(c.Conn, encLen); err != nil {
		return 0, err
	}
	lenPlain, err := c.readAEAD.Open(nil, c.rNonce[:], encLen, nil)
	if err != nil {
		return 0, fmt.Errorf("shadowsocks: decrypt chunk length: %w", err)
	}
	incrementNonce(&c.rNonce)

	payloadLen := int(binary.BigEndian.Uint16(lenPlain)) & maxChunkSize
	if payloadLen == 0 {
		return 0, nil
	}

	encPayload := make([]byte, payloadLen+overhead)
	if _, err := io.ReadFull(c.Conn, encPayload); err != nil {
		return 0, err
	}
	plain, err := c.readAEAD.Open(nil, c.rNonce[:], encPayload, nil)
	if err != nil {
		return 0, fmt.Errorf("shadowsocks: decrypt chunk payload: %w", err)
	}
	incrementNonce(&c.rNonce)

	n := copy(p, plain)
	if n < len(plain) {
		c.leftover = append(c.leftover[:0], plain[n:]...)
	}
	return n, nil
}

type packetConn struct {
	net.PacketConn
	serverAddr *net.UDPAddr
	spec       cipherSpec
	masterKey  []byte
	replay     *saltFilter
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("shadowsocks: nil destination address")
	}
	hdr, err := encodeAddr(addr.String())
	if err != nil {
		return 0, err
	}

	salt := make([]byte, c.spec.saltSize)
	if _, err := rand.Read(salt); err != nil {
		return 0, err
	}
	aead, err := deriveSubkeyAEAD(c.spec, c.masterKey, salt)
	if err != nil {
		return 0, err
	}

	plain := make([]byte, len(hdr)+len(p))
	copy(plain, hdr)
	copy(plain[len(hdr):], p)

	pkt := make([]byte, len(salt), len(salt)+len(plain)+aead.Overhead())
	copy(pkt, salt)
	pkt = aead.Seal(pkt, zeroNonce, plain, nil)

	if _, err := c.PacketConn.WriteTo(pkt, c.serverAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, 65535)
	n, _, err := c.PacketConn.ReadFrom(buf)
	if err != nil {
		return 0, nil, err
	}
	pkt := buf[:n]
	if len(pkt) < c.spec.saltSize {
		return 0, nil, errors.New("shadowsocks: udp packet shorter than salt")
	}
	salt := pkt[:c.spec.saltSize]
	if c.replay != nil && !c.replay.Add(salt) {
		return 0, nil, errors.New("shadowsocks: duplicate udp salt detected")
	}
	aead, err := deriveSubkeyAEAD(c.spec, c.masterKey, salt)
	if err != nil {
		return 0, nil, err
	}
	plain, err := aead.Open(nil, zeroNonce, pkt[c.spec.saltSize:], nil)
	if err != nil {
		return 0, nil, fmt.Errorf("shadowsocks: decrypt udp packet: %w", err)
	}
	srcAddr, payload, err := decodeAddr(plain)
	if err != nil {
		return 0, nil, err
	}
	copied := copy(p, payload)
	return copied, srcAddr, nil
}

func deriveSubkeyAEAD(spec cipherSpec, masterKey, salt []byte) (cipher.AEAD, error) {
	r := hkdf.New(sha1.New, masterKey, salt, subkeyInfo)
	subkey := make([]byte, spec.keySize)
	if _, err := io.ReadFull(r, subkey); err != nil {
		return nil, err
	}
	return spec.newAEAD(subkey)
}

func evpBytesToKey(password []byte, keyLen int) []byte {
	var b, prev []byte
	h := md5.New()
	for len(b) < keyLen {
		h.Reset()
		h.Write(prev)
		h.Write(password)
		prev = h.Sum(nil)
		b = append(b, prev...)
	}
	return b[:keyLen]
}

func incrementNonce(nonce *[nonceSize]byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			break
		}
	}
}

func encodeAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks: invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("shadowsocks: invalid target port %q", portStr)
	}
	host = strings.Trim(host, "[]")

	var buf bytes.Buffer
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf.WriteByte(atypIPv4)
			buf.Write(ip4)
		} else {
			buf.WriteByte(atypIPv6)
			buf.Write(ip.To16())
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("shadowsocks: invalid domain length %d", len(host))
		}
		buf.WriteByte(atypDomain)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	buf.Write(p[:])
	return buf.Bytes(), nil
}

func decodeAddr(b []byte) (net.Addr, []byte, error) {
	if len(b) < 1 {
		return nil, nil, errors.New("shadowsocks: empty address header")
	}
	switch b[0] {
	case atypIPv4:
		if len(b) < 1+4+2 {
			return nil, nil, errors.New("shadowsocks: truncated ipv4 address")
		}
		ip := net.IP(append([]byte(nil), b[1:5]...))
		port := int(binary.BigEndian.Uint16(b[5:7]))
		return &net.UDPAddr{IP: ip, Port: port}, b[7:], nil
	case atypIPv6:
		if len(b) < 1+16+2 {
			return nil, nil, errors.New("shadowsocks: truncated ipv6 address")
		}
		ip := net.IP(append([]byte(nil), b[1:17]...))
		port := int(binary.BigEndian.Uint16(b[17:19]))
		return &net.UDPAddr{IP: ip, Port: port}, b[19:], nil
	case atypDomain:
		if len(b) < 2 {
			return nil, nil, errors.New("shadowsocks: truncated domain length")
		}
		dlen := int(b[1])
		if len(b) < 2+dlen+2 {
			return nil, nil, errors.New("shadowsocks: truncated domain address")
		}
		host := string(b[2 : 2+dlen])
		port := int(binary.BigEndian.Uint16(b[2+dlen : 4+dlen]))
		return domainAddr(net.JoinHostPort(host, strconv.Itoa(port))), b[4+dlen:], nil
	default:
		return nil, nil, fmt.Errorf("shadowsocks: unknown address type 0x%02x", b[0])
	}
}

type domainAddr string

func (d domainAddr) Network() string { return "udp" }
func (d domainAddr) String() string  { return string(d) }

type saltFilter struct {
	mu    sync.Mutex
	max   int
	ring  []string
	index int
	seen  map[string]struct{}
}

func newSaltFilter(max int) *saltFilter {
	if max <= 0 {
		max = 1
	}
	return &saltFilter{
		max: max,
	}
}

func (f *saltFilter) Add(salt []byte) bool {
	k := string(salt)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil {
		initCap := min(f.max, 64)
		f.seen = make(map[string]struct{}, initCap)
		f.ring = make([]string, 0, initCap)
	}
	if _, exists := f.seen[k]; exists {
		return false
	}
	if len(f.ring) < f.max {
		f.ring = append(f.ring, k)
		f.seen[k] = struct{}{}
		return true
	}
	if old := f.ring[f.index]; old != "" {
		delete(f.seen, old)
	}
	f.ring[f.index] = k
	f.seen[k] = struct{}{}
	f.index = (f.index + 1) % f.max
	return true
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}
