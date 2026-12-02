// Package reality implements a VLESS-over-REALITY outbound transport
// using uTLS for ClientHello fingerprinting, X25519 + HKDF-SHA256 + AES-GCM
// SessionId authentication, and VLESS v0 TCP/UDP framing.
package reality

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/transport"
	utls "github.com/refraction-networking/utls"
)

const (
	vlessVersion = 0x00
	vlessCmdTCP  = 0x01
	vlessCmdUDP  = 0x02

	vlessAddrIPv4   = 0x01
	vlessAddrDomain = 0x02
	vlessAddrIPv6   = 0x03

	realityKeySize     = 32
	realityShortIDSize = 8
	defaultTimeout     = 10 * time.Second
)

// Register registers the VLESS-over-REALITY outbound transport under
// "vless-reality" and "reality".
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	factory := func(spec transport.Spec) (transport.Dialer, error) {
		return New(spec)
	}
	reg.Register("vless-reality", factory)
	reg.Register("reality", factory)
}

// Config configures a VLESS-over-REALITY Dialer.
type Config struct {
	Addr        string
	UUID        string
	ServerName  string
	PublicKey   string
	ShortID     string
	Fingerprint string
	Flow        string
	Timeout     time.Duration
	BaseDialer  transport.Dialer
	Resolver    dns.Resolver
	Now         func() time.Time
}

// Dialer establishes outbound TCP and UDP connections over VLESS-REALITY.
type Dialer struct {
	addr        string
	uuid        [16]byte
	serverName  string
	serverPub   *ecdh.PublicKey
	shortID     [realityShortIDSize]byte
	fingerprint utls.ClientHelloID
	flow        string
	timeout     time.Duration
	baseDialer  transport.Dialer
	resolver    dns.Resolver
	now         func() time.Time
}

// New constructs a VLESS-over-REALITY Dialer from transport.Spec.
func New(spec transport.Spec) (*Dialer, error) {
	base := spec.BaseDialer
	if base == nil {
		direct, err := transport.NewDirectDialer(spec)
		if err != nil {
			return nil, fmt.Errorf("reality: init direct dialer: %w", err)
		}
		base = direct
	}

	return NewFromConfig(Config{
		Addr:        spec.Addr,
		UUID:        spec.UUID,
		ServerName:  spec.ServerName,
		PublicKey:   spec.PublicKey,
		ShortID:     spec.ShortID,
		Fingerprint: spec.Fingerprint,
		Flow:        spec.Flow,
		Timeout:     spec.Timeout,
		BaseDialer:  base,
		Resolver:    spec.Resolver,
	})
}

// NewFromConfig constructs a VLESS-over-REALITY Dialer from cfg.
func NewFromConfig(cfg Config) (*Dialer, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		return nil, errors.New("reality: empty server address")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("reality: invalid server address %q: %w", addr, err)
	}

	uuid, err := ParseUUID(cfg.UUID)
	if err != nil {
		return nil, fmt.Errorf("reality: %w", err)
	}

	pubBytes, err := DecodePublicKey(cfg.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("reality: %w", err)
	}
	serverPub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("reality: invalid X25519 public key: %w", err)
	}

	shortID, err := ParseShortID(cfg.ShortID)
	if err != nil {
		return nil, fmt.Errorf("reality: %w", err)
	}

	fp, err := SelectFingerprint(cfg.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("reality: %w", err)
	}

	sni := strings.TrimSpace(cfg.ServerName)
	if sni == "" {
		host, _, _ := net.SplitHostPort(addr)
		sni = host
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	base := cfg.BaseDialer
	if base == nil {
		direct, err := transport.NewDirectDialer(transport.Spec{
			Timeout:  timeout,
			Resolver: cfg.Resolver,
		})
		if err != nil {
			return nil, fmt.Errorf("reality: init direct dialer: %w", err)
		}
		base = direct
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Dialer{
		addr:        addr,
		uuid:        uuid,
		serverName:  sni,
		serverPub:   serverPub,
		shortID:     shortID,
		fingerprint: fp,
		flow:        strings.TrimSpace(cfg.Flow),
		timeout:     timeout,
		baseDialer:  base,
		resolver:    cfg.Resolver,
		now:         nowFn,
	}, nil
}

// SelectFingerprint maps a fingerprint name to a uTLS ClientHelloID.
func SelectFingerprint(name string) (utls.ClientHelloID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "chrome":
		return utls.HelloChrome_Auto, nil
	case "firefox":
		return utls.HelloFirefox_Auto, nil
	case "safari":
		return utls.HelloSafari_Auto, nil
	case "ios":
		return utls.HelloIOS_Auto, nil
	case "random", "randomized":
		return utls.HelloRandomized, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("unsupported fingerprint %q", name)
	}
}

// ParseUUID parses a standard 36-char or 32-char hex UUID into 16 bytes.
func ParseUUID(raw string) ([16]byte, error) {
	var out [16]byte
	s := strings.ReplaceAll(strings.TrimSpace(raw), "-", "")
	if len(s) != 32 {
		return out, fmt.Errorf("invalid UUID %q", raw)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("invalid UUID %q", raw)
	}
	copy(out[:], b)
	return out, nil
}

// DecodePublicKey decodes a 32-byte X25519 public key from base64url or base64.
func DecodePublicKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty public key")
	}
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil && len(b) == realityKeySize {
			return b, nil
		}
	}
	return nil, errors.New("public key must decode to 32 bytes (base64url/base64)")
}

// ParseShortID parses a hex string up to 8 bytes, zero-padding on the right.
func ParseShortID(raw string) ([realityShortIDSize]byte, error) {
	var out [realityShortIDSize]byte
	s := strings.TrimSpace(raw)
	if s == "" {
		return out, nil
	}
	if len(s)%2 != 0 || len(s) > realityShortIDSize*2 {
		return out, fmt.Errorf("invalid short_id %q: must be even hex up to 16 chars", raw)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("invalid short_id %q: %w", raw, err)
	}
	copy(out[:], b)
	return out, nil
}

// DeriveAuthKey derives the 32-byte REALITY authentication key using HKDF-SHA256
// (implemented with HMAC-SHA256) from the X25519 shared secret and ClientHello.Random[:20].
func DeriveAuthKey(sharedSecret, clientRandom20 []byte) ([]byte, error) {
	if len(sharedSecret) != realityKeySize {
		return nil, fmt.Errorf("reality: shared secret must be %d bytes", realityKeySize)
	}
	if len(clientRandom20) < 20 {
		return nil, errors.New("reality: client random must be at least 20 bytes")
	}

	// HKDF-Extract(salt=Random[:20], IKM=sharedSecret)
	extractMac := hmac.New(sha256.New, clientRandom20[:20])
	extractMac.Write(sharedSecret)
	prk := extractMac.Sum(nil)

	// HKDF-Expand(PRK, info="REALITY", L=32)
	expandMac := hmac.New(sha256.New, prk)
	expandMac.Write([]byte("REALITY"))
	expandMac.Write([]byte{0x01})
	return expandMac.Sum(nil), nil
}

// EncryptSessionID constructs and AES-256-GCM encrypts the 32-byte REALITY SessionId.
func EncryptSessionID(authKey, nonce12 []byte, shortID [realityShortIDSize]byte, now time.Time, aad []byte) ([]byte, error) {
	if len(authKey) != realityKeySize {
		return nil, errors.New("reality: authKey must be 32 bytes")
	}
	if len(nonce12) != 12 {
		return nil, errors.New("reality: nonce must be 12 bytes")
	}

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	var plain [16]byte
	plain[0] = 1
	plain[1] = 8
	plain[2] = 2
	plain[3] = 0
	binary.BigEndian.PutUint32(plain[4:8], uint32(now.Unix()))
	copy(plain[8:16], shortID[:])

	return gcm.Seal(nil, nonce12, plain[:], aad), nil
}

// VerifyPeerCertHMAC verifies that a REALITY server's leaf certificate
// carries a valid HMAC-SHA512(authKey, pubKeyMaterial) signature.
func VerifyPeerCertHMAC(authKey []byte, rawCerts [][]byte) error {
	if len(rawCerts) == 0 {
		return errors.New("reality: server presented no certificates")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("reality: parse server certificate: %w", err)
	}
	var msg []byte
	switch pub := cert.PublicKey.(type) {
	case ed25519.PublicKey:
		msg = pub
	case *ecdsa.PublicKey:
		msg = cert.RawSubjectPublicKeyInfo
	default:
		return errors.New("reality: server certificate uses unsupported key type (possible fallback)")
	}
	mac := hmac.New(sha512.New, authKey)
	mac.Write(msg)
	expected := mac.Sum(nil)
	if !hmac.Equal(expected, cert.Signature) {
		return errors.New("reality: server certificate HMAC verification failed")
	}
	return nil
}

// DialContext establishes a VLESS-over-REALITY stream to addr.
// Supported networks: "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6".
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cmd byte
	switch strings.ToLower(network) {
	case "tcp", "tcp4", "tcp6":
		cmd = vlessCmdTCP
	case "udp", "udp4", "udp6":
		cmd = vlessCmdUDP
	default:
		return nil, fmt.Errorf("reality: unsupported network %q", network)
	}
	return d.dialVLESS(ctx, cmd, addr)
}

// DialPacket establishes a VLESS-over-REALITY UDP packet association.
func (d *Dialer) DialPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pc := &vlessPacketConn{
		dialer: d,
		ctx:    ctx,
	}
	if strings.TrimSpace(addr) != "" {
		conn, raddr, err := d.dialVLESSWithAddr(ctx, vlessCmdUDP, addr)
		if err != nil {
			return nil, err
		}
		pc.conn = conn
		pc.remoteAddr = raddr
	}
	return pc, nil
}

func (d *Dialer) dialVLESS(ctx context.Context, cmd byte, targetAddr string) (net.Conn, error) {
	c, _, err := d.dialVLESSWithAddr(ctx, cmd, targetAddr)
	return c, err
}

func (d *Dialer) dialVLESSWithAddr(ctx context.Context, cmd byte, targetAddr string) (*vlessConn, net.Addr, error) {
	dialCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && d.timeout > 0 {
		var cancel context.CancelFunc
		dialCtx, cancel = context.WithTimeout(ctx, d.timeout)
		defer cancel()
	}

	serverAddr, err := d.resolveServerAddr(dialCtx)
	if err != nil {
		return nil, nil, err
	}

	rawConn, err := d.baseDialer.DialContext(dialCtx, "tcp", serverAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("reality: dial %s: %w", serverAddr, err)
	}

	uconn, err := d.handshakeREALITY(dialCtx, rawConn)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}

	hdr, raddr, err := buildVLESSHeader(d.uuid, d.flow, cmd, targetAddr)
	if err != nil {
		_ = uconn.Close()
		return nil, nil, err
	}

	if _, err := uconn.Write(hdr); err != nil {
		_ = uconn.Close()
		return nil, nil, fmt.Errorf("reality: write VLESS header: %w", err)
	}

	return &vlessConn{Conn: uconn}, raddr, nil
}

func (d *Dialer) resolveServerAddr(ctx context.Context) (string, error) {
	if d.resolver == nil {
		return d.addr, nil
	}
	host, port, err := net.SplitHostPort(d.addr)
	if err != nil {
		return d.addr, nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.addr, nil
	}
	addrs, err := d.resolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return "", fmt.Errorf("reality: resolve %q: %w", host, err)
	}
	if len(addrs) == 0 {
		return "", fmt.Errorf("reality: no addresses resolved for %q", host)
	}
	return net.JoinHostPort(addrs[0].String(), port), nil
}

func (d *Dialer) handshakeREALITY(ctx context.Context, rawConn net.Conn) (*utls.UConn, error) {
	var authKey []byte

	tlsCfg := &utls.Config{
		ServerName:         d.serverName,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return VerifyPeerCertHMAC(authKey, rawCerts)
		},
	}

	uconn := utls.UClient(rawConn, tlsCfg, d.fingerprint)
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("reality: build uTLS handshake state: %w", err)
	}

	ecdheKey := extractECDHEKey(uconn)
	if ecdheKey == nil {
		return nil, errors.New("reality: uTLS handshake state missing X25519 key share")
	}

	sharedSecret, err := ecdheKey.ECDH(d.serverPub)
	if err != nil {
		return nil, fmt.Errorf("reality: X25519 ECDH: %w", err)
	}

	hello := uconn.HandshakeState.Hello
	if len(hello.Random) < 32 {
		return nil, errors.New("reality: ClientHello random too short")
	}

	authKey, err = DeriveAuthKey(sharedSecret, hello.Random[:20])
	if err != nil {
		return nil, err
	}

	hello.SessionId = make([]byte, 32)
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, fmt.Errorf("reality: marshal ClientHello AAD: %w", err)
	}

	aad := make([]byte, len(hello.Raw))
	copy(aad, hello.Raw)

	sessionID, err := EncryptSessionID(authKey, hello.Random[20:32], d.shortID, d.now(), aad)
	if err != nil {
		return nil, fmt.Errorf("reality: encrypt SessionId: %w", err)
	}

	hello.SessionId = sessionID
	if err := uconn.MarshalClientHello(); err != nil {
		return nil, fmt.Errorf("reality: marshal ClientHello with SessionId: %w", err)
	}

	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("reality: uTLS handshake: %w", err)
	}
	return uconn, nil
}

func extractECDHEKey(uconn *utls.UConn) *ecdh.PrivateKey {
	s13 := uconn.HandshakeState.State13
	if s13.KeyShareKeys != nil {
		if s13.KeyShareKeys.Ecdhe != nil && s13.KeyShareKeys.Ecdhe.Curve() == ecdh.X25519() {
			return s13.KeyShareKeys.Ecdhe
		}
		if s13.KeyShareKeys.MlkemEcdhe != nil && s13.KeyShareKeys.MlkemEcdhe.Curve() == ecdh.X25519() {
			return s13.KeyShareKeys.MlkemEcdhe
		}
	}
	if s13.EcdheKey != nil && s13.EcdheKey.Curve() == ecdh.X25519() {
		return s13.EcdheKey
	}
	return nil
}

func buildVLESSHeader(uuid [16]byte, flow string, cmd byte, targetAddr string) ([]byte, net.Addr, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("reality: invalid target address %q: %w", targetAddr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 0 || portNum > 65535 {
		return nil, nil, fmt.Errorf("reality: invalid target port %q", portStr)
	}

	var addons []byte
	if flow != "" {
		// Protobuf Addons{Flow: flow} -> field 1, wire type 2 (0x0a), varint len, bytes
		addons = make([]byte, 0, 2+len(flow))
		addons = append(addons, 0x0a)
		addons = binary.AppendUvarint(addons, uint64(len(flow)))
		addons = append(addons, flow...)
	}

	var buf bytes.Buffer
	buf.WriteByte(vlessVersion)
	buf.Write(uuid[:])
	buf.WriteByte(byte(len(addons)))
	buf.Write(addons)
	buf.WriteByte(cmd)

	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	buf.Write(portBuf[:])

	var raddr net.Addr
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf.WriteByte(vlessAddrIPv4)
			buf.Write(ip4)
			raddr = &net.UDPAddr{IP: ip4, Port: portNum}
		} else {
			ip16 := ip.To16()
			buf.WriteByte(vlessAddrIPv6)
			buf.Write(ip16)
			raddr = &net.UDPAddr{IP: ip16, Port: portNum}
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, nil, fmt.Errorf("reality: invalid domain length for %q", host)
		}
		buf.WriteByte(vlessAddrDomain)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
		raddr = &net.UDPAddr{Port: portNum}
	}

	return buf.Bytes(), raddr, nil
}

// vlessConn wraps the uTLS connection to strip the VLESS v0 response header on first Read.
type vlessConn struct {
	net.Conn
	respOnce sync.Once
	respErr  error
}

func (c *vlessConn) Read(p []byte) (int, error) {
	c.respOnce.Do(func() {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			c.respErr = err
			return
		}
		if hdr[0] != vlessVersion {
			c.respErr = fmt.Errorf("reality: unexpected VLESS response version %d", hdr[0])
			return
		}
		if hdr[1] > 0 {
			addon := make([]byte, hdr[1])
			if _, err := io.ReadFull(c.Conn, addon); err != nil {
				c.respErr = err
				return
			}
		}
	})
	if c.respErr != nil {
		return 0, c.respErr
	}
	return c.Conn.Read(p)
}

// vlessPacketConn implements net.PacketConn over a VLESS UDP stream using
// 2-byte big-endian length-prefixed datagrams.
type vlessPacketConn struct {
	dialer *Dialer
	ctx    context.Context

	mu         sync.Mutex
	conn       *vlessConn
	remoteAddr net.Addr
	closed     atomic.Bool
}

func (p *vlessPacketConn) ensureConn(dst net.Addr) (*vlessConn, net.Addr, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Load() {
		return nil, nil, net.ErrClosed
	}
	if p.conn != nil {
		return p.conn, p.remoteAddr, nil
	}
	if dst == nil {
		return nil, nil, errors.New("reality: nil destination address")
	}
	c, raddr, err := p.dialer.dialVLESSWithAddr(p.ctx, vlessCmdUDP, dst.String())
	if err != nil {
		return nil, nil, err
	}
	p.conn = c
	p.remoteAddr = raddr
	return c, raddr, nil
}

func (p *vlessPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	p.mu.Lock()
	c := p.conn
	raddr := p.remoteAddr
	p.mu.Unlock()

	if c == nil {
		return 0, nil, net.ErrClosed
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if pktLen > len(b) {
		payload := make([]byte, pktLen)
		if _, err := io.ReadFull(c, payload); err != nil {
			return 0, nil, err
		}
		n := copy(b, payload)
		return n, raddr, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(c, b[:pktLen]); err != nil {
		return 0, nil, err
	}
	return pktLen, raddr, nil
}

func (p *vlessPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) > 65535 {
		return 0, errors.New("reality: UDP payload exceeds 65535 bytes")
	}
	c, _, err := p.ensureConn(addr)
	if err != nil {
		return 0, err
	}
	frame := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(b)))
	copy(frame[2:], b)
	if _, err := c.Write(frame); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *vlessPacketConn) Close() error {
	p.closed.Store(true)
	p.mu.Lock()
	c := p.conn
	p.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

func (p *vlessPacketConn) LocalAddr() net.Addr {
	p.mu.Lock()
	c := p.conn
	p.mu.Unlock()
	if c != nil {
		return c.LocalAddr()
	}
	return &net.UDPAddr{}
}

func (p *vlessPacketConn) SetDeadline(t time.Time) error {
	p.mu.Lock()
	c := p.conn
	p.mu.Unlock()
	if c != nil {
		return c.SetDeadline(t)
	}
	return nil
}

func (p *vlessPacketConn) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	c := p.conn
	p.mu.Unlock()
	if c != nil {
		return c.SetReadDeadline(t)
	}
	return nil
}

func (p *vlessPacketConn) SetWriteDeadline(t time.Time) error {
	p.mu.Lock()
	c := p.conn
	p.mu.Unlock()
	if c != nil {
		return c.SetWriteDeadline(t)
	}
	return nil
}
