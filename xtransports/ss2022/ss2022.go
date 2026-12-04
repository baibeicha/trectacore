// Package ss2022 implements Shadowsocks 2022 (SIP022) outbound TCP and UDP
// transports: 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, and
// 2022-blake3-chacha20-poly1305.
package ss2022

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/ssrf"
	"github.com/baibeicha/trectacore/transport"
	"golang.org/x/crypto/chacha20poly1305"
	"lukechampine.com/blake3"
)

const (
	defaultTimeout      = 10 * time.Second
	maxChunkSize        = 0xFFFF
	nonceSize           = 12
	sessionSubkeyCtx    = "shadowsocks 2022 session subkey"
	streamTypeClient    = 0
	streamTypeServer    = 1
	maxTimestampDrift   = 30 // seconds
	maxSalts            = 65536
	udpPaddingSize      = 0
	tcpHeaderFixedSize  = 1 + 8 + 2
	tcpMinPaddingLength = 0

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

type cipherSpec struct {
	name     string
	keySize  int
	saltSize int
	isChaCha bool
	newAEAD  func(key []byte) (cipher.AEAD, error)
}

var supportedCiphers = map[string]cipherSpec{
	"2022-blake3-aes-128-gcm": {
		name:     "2022-blake3-aes-128-gcm",
		keySize:  16,
		saltSize: 16,
		newAEAD:  newAESGCM,
	},
	"2022-blake3-aes-256-gcm": {
		name:     "2022-blake3-aes-256-gcm",
		keySize:  32,
		saltSize: 32,
		newAEAD:  newAESGCM,
	},
	"2022-blake3-chacha20-poly1305": {
		name:     "2022-blake3-chacha20-poly1305",
		keySize:  32,
		saltSize: 32,
		isChaCha: true,
		newAEAD:  chacha20poly1305.New,
	},
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Config configures a Shadowsocks 2022 Dialer.
type Config struct {
	Addr          string
	Method        string
	PreSharedKey  string
	Password      string
	Timeout       time.Duration
	LocalAddr     string
	Guard         *ssrf.Guard
	Control       func(network, address string, c syscall.RawConn) error
	PacketControl func(network, address string, c syscall.RawConn) error
	Resolver      dns.Resolver
	BaseDialer    transport.Dialer
}

// Dialer establishes outbound TCP and UDP connections through a Shadowsocks 2022 server.
type Dialer struct {
	serverAddr    string
	method        string
	spec          cipherSpec
	psk           []byte
	timeout       time.Duration
	localAddr     string
	packetControl func(network, address string, c syscall.RawConn) error
	guard         *ssrf.Guard
	resolver      dns.Resolver
	baseDialer    transport.Dialer
	replay        *saltFilter
	nowFunc       func() time.Time
}

// New creates a Shadowsocks 2022 Dialer from cfg.
func New(cfg Config) (*Dialer, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		return nil, errors.New("ss2022: empty server address")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("ss2022: invalid server address %q: %w", addr, err)
	}

	method := strings.ToLower(strings.TrimSpace(cfg.Method))
	cspec, ok := supportedCiphers[method]
	if !ok {
		return nil, fmt.Errorf("ss2022: unsupported cipher method %q", method)
	}

	rawPSK := strings.TrimSpace(cfg.PreSharedKey)
	if rawPSK == "" {
		rawPSK = strings.TrimSpace(cfg.Password)
	}
	if rawPSK == "" {
		return nil, errors.New("ss2022: empty pre-shared key")
	}

	// Support single PSK or colon-separated iPSK:uPSK (use last key for session).
	if strings.Contains(rawPSK, ":") {
		parts := strings.Split(rawPSK, ":")
		rawPSK = parts[len(parts)-1]
	}

	psk, err := decodeBase64Flexible(rawPSK)
	if err != nil {
		return nil, fmt.Errorf("ss2022: decode base64 psk: %w", err)
	}
	if len(psk) != cspec.keySize {
		return nil, fmt.Errorf("ss2022: invalid psk length %d for %s (want %d)", len(psk), method, cspec.keySize)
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
		psk:           psk,
		timeout:       timeout,
		localAddr:     strings.TrimSpace(cfg.LocalAddr),
		packetControl: cfg.PacketControl,
		guard:         cfg.Guard,
		resolver:      cfg.Resolver,
		baseDialer:    baseDialer,
		replay:        newSaltFilter(maxSalts),
		nowFunc:       time.Now,
	}, nil
}

// NewFromSpec constructs a Shadowsocks 2022 Dialer from a transport.Spec.
func NewFromSpec(spec transport.Spec) (*Dialer, error) {
	method := strings.TrimSpace(spec.Method)
	if method == "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(spec.Type)), "2022-blake3-") {
		method = strings.TrimSpace(spec.Type)
	}
	return New(Config{
		Addr:          spec.Addr,
		Method:        method,
		PreSharedKey:  spec.PreSharedKey,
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

// IsMethod2022 reports whether method is a supported Shadowsocks 2022 cipher name.
func IsMethod2022(method string) bool {
	_, ok := supportedCiphers[strings.ToLower(strings.TrimSpace(method))]
	return ok
}

// Register registers "ss2022" and all "2022-blake3-*" schemes on reg.
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	factory := func(spec transport.Spec) (transport.Dialer, error) {
		return NewFromSpec(spec)
	}
	reg.Register("ss2022", factory)
	for name := range supportedCiphers {
		reg.Register(name, factory)
	}
}

// DialContext opens a Shadowsocks 2022 TCP stream to addr.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("ss2022: unsupported network %q", network)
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

// DialOnConn establishes a Shadowsocks 2022 TCP stream over an existing net.Conn.
func (d *Dialer) DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("ss2022: nil connection")
	}
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "", "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("ss2022: unsupported network %q", network)
	}

	targetHdr, err := encodeAddr(addr)
	if err != nil {
		return nil, err
	}

	sc := &clientStreamConn{
		Conn:      conn,
		spec:      d.spec,
		psk:       d.psk,
		targetHdr: targetHdr,
		replay:    d.replay,
		nowFunc:   d.nowFunc,
	}

	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetWriteDeadline(dl)
			defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
		}
	}
	if err := sc.sendRequestHeader(nil); err != nil {
		return nil, err
	}
	return sc, nil
}

// DialPacket opens a Shadowsocks 2022 UDP PacketConn.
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

	var sidBuf [8]byte
	if _, err := rand.Read(sidBuf[:]); err != nil {
		_ = pc.Close()
		return nil, err
	}
	sessionID := binary.BigEndian.Uint64(sidBuf[:])

	return &clientPacketConn{
		PacketConn: pc,
		serverAddr: srvUDP,
		spec:       d.spec,
		psk:        d.psk,
		sessionID:  sessionID,
		nowFunc:    d.nowFunc,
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
			return nil, fmt.Errorf("ss2022: no addresses resolved for %q", host)
		}
		return &net.UDPAddr{IP: net.IP(ips[0].AsSlice()), Port: port}, nil
	}
	return net.ResolveUDPAddr("udp", d.serverAddr)
}

type clientStreamConn struct {
	net.Conn
	spec      cipherSpec
	psk       []byte
	targetHdr []byte
	replay    *saltFilter
	nowFunc   func() time.Time

	writeMu   sync.Mutex
	reqSalt   []byte
	writeAEAD cipher.AEAD
	wNonce    [nonceSize]byte

	readMu   sync.Mutex
	readAEAD cipher.AEAD
	rNonce   [nonceSize]byte
	leftover []byte
}

func (c *clientStreamConn) sendRequestHeader(initialPayload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeAEAD != nil {
		return nil
	}

	salt := make([]byte, c.spec.saltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	aead, err := deriveSessionAEAD(c.spec, c.psk, salt)
	if err != nil {
		return err
	}
	c.reqSalt = salt
	c.writeAEAD = aead

	// Variable header: addr + paddingLen(2) + padding + initialPayload
	var varHdr bytes.Buffer
	varHdr.Write(c.targetHdr)
	var padLenBuf [2]byte
	binary.BigEndian.PutUint16(padLenBuf[:], tcpMinPaddingLength)
	varHdr.Write(padLenBuf[:])
	if len(initialPayload) > 0 {
		varHdr.Write(initialPayload)
	}
	varPlain := varHdr.Bytes()

	// Fixed header: type(1) + timestamp(8) + varHdrLen(2)
	var fixedPlain [tcpHeaderFixedSize]byte
	fixedPlain[0] = streamTypeClient
	binary.BigEndian.PutUint64(fixedPlain[1:9], uint64(c.nowFunc().Unix()))
	binary.BigEndian.PutUint16(fixedPlain[9:11], uint16(len(varPlain)))

	overhead := aead.Overhead()
	var out bytes.Buffer
	out.Write(salt)

	encFixed := aead.Seal(make([]byte, 0, len(fixedPlain)+overhead), c.wNonce[:], fixedPlain[:], nil)
	incrementNonce(&c.wNonce)
	out.Write(encFixed)

	encVar := aead.Seal(make([]byte, 0, len(varPlain)+overhead), c.wNonce[:], varPlain, nil)
	incrementNonce(&c.wNonce)
	out.Write(encVar)

	_, err = c.Conn.Write(out.Bytes())
	return err
}

func (c *clientStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}

	total := 0
	var out bytes.Buffer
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

func (c *clientStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.leftover) > 0 {
		n := copy(p, c.leftover)
		c.leftover = c.leftover[n:]
		return n, nil
	}

	if c.readAEAD == nil {
		srvSalt := make([]byte, c.spec.saltSize)
		if _, err := io.ReadFull(c.Conn, srvSalt); err != nil {
			return 0, err
		}
		if c.replay != nil && !c.replay.Add(srvSalt) {
			return 0, errors.New("ss2022: duplicate server salt")
		}
		aead, err := deriveSessionAEAD(c.spec, c.psk, srvSalt)
		if err != nil {
			return 0, err
		}
		c.readAEAD = aead

		// Response fixed header: type(1) + timestamp(8) + requestSalt(saltSize) + initialLen(2)
		overhead := aead.Overhead()
		respFixedLen := 1 + 8 + c.spec.saltSize + 2
		encRespFixed := make([]byte, respFixedLen+overhead)
		if _, err := io.ReadFull(c.Conn, encRespFixed); err != nil {
			return 0, err
		}
		respFixed, err := aead.Open(nil, c.rNonce[:], encRespFixed, nil)
		if err != nil {
			return 0, fmt.Errorf("ss2022: decrypt response header: %w", err)
		}
		incrementNonce(&c.rNonce)

		if respFixed[0] != streamTypeServer {
			return 0, fmt.Errorf("ss2022: unexpected response stream type %d", respFixed[0])
		}
		ts := int64(binary.BigEndian.Uint64(respFixed[1:9]))
		if diff := c.nowFunc().Unix() - ts; diff > maxTimestampDrift || diff < -maxTimestampDrift {
			return 0, fmt.Errorf("ss2022: response timestamp out of range (drift %ds)", diff)
		}
		echoSalt := respFixed[9 : 9+c.spec.saltSize]
		if !bytes.Equal(echoSalt, c.reqSalt) {
			return 0, errors.New("ss2022: response request_salt mismatch")
		}

		initLen := int(binary.BigEndian.Uint16(respFixed[9+c.spec.saltSize:]))
		if initLen > 0 {
			encInit := make([]byte, initLen+overhead)
			if _, err := io.ReadFull(c.Conn, encInit); err != nil {
				return 0, err
			}
			plainInit, err := aead.Open(nil, c.rNonce[:], encInit, nil)
			if err != nil {
				return 0, fmt.Errorf("ss2022: decrypt initial payload: %w", err)
			}
			incrementNonce(&c.rNonce)

			n := copy(p, plainInit)
			if n < len(plainInit) {
				c.leftover = append(c.leftover[:0], plainInit[n:]...)
			}
			return n, nil
		}
	}

	overhead := c.readAEAD.Overhead()
	encLen := make([]byte, 2+overhead)
	if _, err := io.ReadFull(c.Conn, encLen); err != nil {
		return 0, err
	}
	lenPlain, err := c.readAEAD.Open(nil, c.rNonce[:], encLen, nil)
	if err != nil {
		return 0, fmt.Errorf("ss2022: decrypt chunk length: %w", err)
	}
	incrementNonce(&c.rNonce)

	payloadLen := int(binary.BigEndian.Uint16(lenPlain))
	if payloadLen == 0 {
		return 0, nil
	}
	encPayload := make([]byte, payloadLen+overhead)
	if _, err := io.ReadFull(c.Conn, encPayload); err != nil {
		return 0, err
	}
	plain, err := c.readAEAD.Open(nil, c.rNonce[:], encPayload, nil)
	if err != nil {
		return 0, fmt.Errorf("ss2022: decrypt chunk payload: %w", err)
	}
	incrementNonce(&c.rNonce)

	n := copy(p, plain)
	if n < len(plain) {
		c.leftover = append(c.leftover[:0], plain[n:]...)
	}
	return n, nil
}

type clientPacketConn struct {
	net.PacketConn
	serverAddr *net.UDPAddr
	spec       cipherSpec
	psk        []byte
	sessionID  uint64
	packetID   atomic.Uint64
	nowFunc    func() time.Time
}

func (c *clientPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("ss2022: nil destination address")
	}
	hdr, err := encodeAddr(addr.String())
	if err != nil {
		return 0, err
	}

	pktID := c.packetID.Add(1) - 1
	ts := uint64(c.nowFunc().Unix())

	var body bytes.Buffer
	body.WriteByte(streamTypeClient)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], ts)
	body.Write(tsBuf[:])
	var padLen [2]byte
	binary.BigEndian.PutUint16(padLen[:], udpPaddingSize)
	body.Write(padLen[:])
	body.Write(hdr)
	body.Write(p)

	pkt, err := sealUDPPacket(c.spec, c.psk, c.sessionID, pktID, body.Bytes())
	if err != nil {
		return 0, err
	}
	if _, err := c.PacketConn.WriteTo(pkt, c.serverAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *clientPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, 65535)
	n, _, err := c.PacketConn.ReadFrom(buf)
	if err != nil {
		return 0, nil, err
	}

	_, _, body, err := openUDPPacket(c.spec, c.psk, buf[:n])
	if err != nil {
		return 0, nil, err
	}
	// Server UDP body: type(1) + timestamp(8) + clientSessionID(8) + padLen(2) + padding + addr + payload
	if len(body) < 1+8+8+2 {
		return 0, nil, errors.New("ss2022: truncated udp server body")
	}
	if body[0] != streamTypeServer {
		return 0, nil, fmt.Errorf("ss2022: unexpected udp packet type %d", body[0])
	}
	ts := int64(binary.BigEndian.Uint64(body[1:9]))
	if diff := c.nowFunc().Unix() - ts; diff > maxTimestampDrift || diff < -maxTimestampDrift {
		return 0, nil, fmt.Errorf("ss2022: udp timestamp out of range (drift %ds)", diff)
	}
	echoSID := binary.BigEndian.Uint64(body[9:17])
	if echoSID != c.sessionID {
		return 0, nil, errors.New("ss2022: udp session_id mismatch")
	}
	padLen := int(binary.BigEndian.Uint16(body[17:19]))
	rest := body[19:]
	if len(rest) < padLen {
		return 0, nil, errors.New("ss2022: truncated udp padding")
	}
	srcAddr, payload, err := decodeAddr(rest[padLen:])
	if err != nil {
		return 0, nil, err
	}
	copied := copy(p, payload)
	return copied, srcAddr, nil
}

func sealUDPPacket(spec cipherSpec, psk []byte, sessionID, packetID uint64, body []byte) ([]byte, error) {
	if spec.isChaCha {
		aead, err := chacha20poly1305.NewX(psk)
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, chacha20poly1305.NonceSizeX)
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		plain := make([]byte, 16+len(body))
		binary.BigEndian.PutUint64(plain[0:8], sessionID)
		binary.BigEndian.PutUint64(plain[8:16], packetID)
		copy(plain[16:], body)

		out := make([]byte, len(nonce), len(nonce)+len(plain)+aead.Overhead())
		copy(out, nonce)
		return aead.Seal(out, nonce, plain, nil), nil
	}

	var sidBytes [8]byte
	binary.BigEndian.PutUint64(sidBytes[:], sessionID)
	aead, err := deriveSessionAEAD(spec, psk, sidBytes[:])
	if err != nil {
		return nil, err
	}

	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], sessionID)
	binary.BigEndian.PutUint64(hdr[8:16], packetID)
	block, err := aes.NewCipher(psk)
	if err != nil {
		return nil, err
	}
	var encHdr [16]byte
	block.Encrypt(encHdr[:], hdr[:])

	var nonce [nonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], packetID)

	out := make([]byte, 16, 16+len(body)+aead.Overhead())
	copy(out, encHdr[:])
	return aead.Seal(out, nonce[:], body, nil), nil
}

func openUDPPacket(spec cipherSpec, psk, pkt []byte) (sessionID, packetID uint64, body []byte, err error) {
	if spec.isChaCha {
		aead, err := chacha20poly1305.NewX(psk)
		if err != nil {
			return 0, 0, nil, err
		}
		ns := chacha20poly1305.NonceSizeX
		if len(pkt) < ns+16 {
			return 0, 0, nil, errors.New("ss2022: truncated xchacha20 udp packet")
		}
		plain, err := aead.Open(nil, pkt[:ns], pkt[ns:], nil)
		if err != nil {
			return 0, 0, nil, err
		}
		if len(plain) < 16 {
			return 0, 0, nil, errors.New("ss2022: truncated udp plaintext")
		}
		return binary.BigEndian.Uint64(plain[0:8]), binary.BigEndian.Uint64(plain[8:16]), plain[16:], nil
	}

	if len(pkt) < 16 {
		return 0, 0, nil, errors.New("ss2022: truncated aes udp packet")
	}
	block, err := aes.NewCipher(psk)
	if err != nil {
		return 0, 0, nil, err
	}
	var hdr [16]byte
	block.Decrypt(hdr[:], pkt[:16])
	sessionID = binary.BigEndian.Uint64(hdr[0:8])
	packetID = binary.BigEndian.Uint64(hdr[8:16])

	aead, err := deriveSessionAEAD(spec, psk, hdr[0:8])
	if err != nil {
		return 0, 0, nil, err
	}
	var nonce [nonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], packetID)
	body, err = aead.Open(nil, nonce[:], pkt[16:], nil)
	if err != nil {
		return 0, 0, nil, err
	}
	return sessionID, packetID, body, nil
}

func deriveSessionAEAD(spec cipherSpec, psk, salt []byte) (cipher.AEAD, error) {
	material := make([]byte, len(psk)+len(salt))
	copy(material, psk)
	copy(material[len(psk):], salt)
	derived := make([]byte, spec.keySize)
	blake3.DeriveKey(derived, sessionSubkeyCtx, material)
	return spec.newAEAD(derived)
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
		return nil, fmt.Errorf("ss2022: invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("ss2022: invalid target port %q", portStr)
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
			return nil, fmt.Errorf("ss2022: invalid domain length %d", len(host))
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
		return nil, nil, errors.New("ss2022: empty address header")
	}
	switch b[0] {
	case atypIPv4:
		if len(b) < 1+4+2 {
			return nil, nil, errors.New("ss2022: truncated ipv4 address")
		}
		ip := net.IP(append([]byte(nil), b[1:5]...))
		port := int(binary.BigEndian.Uint16(b[5:7]))
		return &net.UDPAddr{IP: ip, Port: port}, b[7:], nil
	case atypIPv6:
		if len(b) < 1+16+2 {
			return nil, nil, errors.New("ss2022: truncated ipv6 address")
		}
		ip := net.IP(append([]byte(nil), b[1:17]...))
		port := int(binary.BigEndian.Uint16(b[17:19]))
		return &net.UDPAddr{IP: ip, Port: port}, b[19:], nil
	case atypDomain:
		if len(b) < 2 {
			return nil, nil, errors.New("ss2022: truncated domain length")
		}
		dlen := int(b[1])
		if len(b) < 2+dlen+2 {
			return nil, nil, errors.New("ss2022: truncated domain address")
		}
		host := string(b[2 : 2+dlen])
		port := int(binary.BigEndian.Uint16(b[2+dlen : 4+dlen]))
		return domainAddr(net.JoinHostPort(host, strconv.Itoa(port))), b[4+dlen:], nil
	default:
		return nil, nil, fmt.Errorf("ss2022: unknown address type 0x%02x", b[0])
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
