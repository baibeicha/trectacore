package ss2022

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/baibeicha/trectacore/inbound"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/ssrf"
)

const (
	defaultHandshakeTimeout = 10 * time.Second
	udpSessionIdleTimeout   = 2 * time.Minute
	udpCleanupInterval      = 30 * time.Second
	udpReplayWindowWords    = 16 // 16 * 64 = 1024 packet IDs
	udpReplayWindowSize     = udpReplayWindowWords * 64
	maxReplaySessions       = 65536
	udpPacketWorkers        = 8
	udpPacketQueueSize      = 256
)

var (
	ss2022StreamBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, maxChunkSize+64)
			return &b
		},
	}
	ss2022WriteBufPool = sync.Pool{
		New: func() any {
			return new(bytes.Buffer)
		},
	}
	ss2022UDPBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 65535)
			return &b
		},
	}
)

// RegisterInbound registers "ss2022" and all supported "2022-blake3-*" inbound
// listener factories on reg.
func RegisterInbound(reg *inbound.Registry) {
	if reg == nil {
		return
	}
	factory := func(spec inbound.Spec) (inbound.ListenerServer, error) {
		return NewServerFromSpec(spec)
	}
	reg.Register("ss2022", factory)
	for name := range supportedCiphers {
		reg.Register(name, factory)
	}
}

// ServerConfig configures an inbound Shadowsocks 2022 Server.
type ServerConfig struct {
	Method       string // "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
	PreSharedKey string
	Password     string
	Users        []inbound.UserSpec // optional multi-user / ID mapping
	Backend      inbound.Backend
	Guard        *ssrf.Guard
	Now          func() time.Time
}

type ssUserEntry struct {
	id   string
	psk  []byte
	tags map[string]string
}

type ssUserTable struct {
	entries []ssUserEntry
}

// Server is an inbound Shadowsocks 2022 TCP+UDP proxy server implementing
// inbound.ListenerServer.
type Server struct {
	method       string
	spec         cipherSpec
	aeadOverhead int
	users        atomic.Pointer[ssUserTable]
	backend      inbound.Backend
	guard        *ssrf.Guard
	replay       *saltFilter
	nowFunc      func() time.Time

	mu          sync.Mutex
	listeners   map[net.Listener]struct{}
	packetConns map[net.PacketConn]struct{}
	udpAddr     net.Addr
	baseCtx     context.Context
	cancel      context.CancelFunc
	activeWg    sync.WaitGroup
	closed      atomic.Bool
}

// NewServer constructs an inbound Shadowsocks 2022 Server from cfg.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Backend == nil {
		return nil, inbound.ErrNilBackend
	}

	method := strings.ToLower(strings.TrimSpace(cfg.Method))
	cspec, ok := supportedCiphers[method]
	if !ok {
		return nil, fmt.Errorf("ss2022: unsupported cipher method %q", cfg.Method)
	}

	users, err := buildSSUsers(cspec, cfg.PreSharedKey, cfg.Password, cfg.Users)
	if err != nil {
		return nil, err
	}

	sampleAEAD, err := deriveSessionAEAD(cspec, users[0].psk, make([]byte, cspec.saltSize))
	if err != nil {
		return nil, err
	}

	nowFunc := cfg.Now
	if nowFunc == nil {
		nowFunc = time.Now
	}

	srv := &Server{
		method:       method,
		spec:         cspec,
		aeadOverhead: sampleAEAD.Overhead(),
		backend:      cfg.Backend,
		guard:        cfg.Guard,
		replay:       newSaltFilter(maxSalts),
		nowFunc:      nowFunc,
	}
	srv.users.Store(&ssUserTable{entries: users})
	return srv, nil
}

// UpdateUsers atomically replaces the active Shadowsocks 2022 user PSK table on s.
func (s *Server) UpdateUsers(cfg inbound.UserUpdateConfig) error {
	if s == nil {
		return nil
	}
	if len(cfg.Users) == 0 && strings.TrimSpace(cfg.PreSharedKey) == "" && strings.TrimSpace(cfg.Password) == "" {
		s.users.Store(&ssUserTable{})
		return nil
	}
	rawUsers := make([]inbound.UserSpec, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		rawUsers = append(rawUsers, inbound.UserSpec{
			ID:       u.ID,
			Username: u.Username,
			Password: u.Password,
			Token:    u.Token,
		})
	}
	entries, err := buildSSUsers(s.spec, cfg.PreSharedKey, cfg.Password, rawUsers)
	if err != nil {
		return err
	}
	s.users.Store(&ssUserTable{entries: entries})
	return nil
}

// NewServerFromSpec constructs an inbound Shadowsocks 2022 Server from an inbound.Spec.
func NewServerFromSpec(spec inbound.Spec) (*Server, error) {
	method := strings.TrimSpace(spec.Method)
	if method == "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(spec.Type)), "2022-blake3-") {
		method = strings.TrimSpace(spec.Type)
	}
	users := spec.Users
	if len(users) == 0 && spec.Auth != nil {
		users = spec.Auth.Users
	}
	return NewServer(ServerConfig{
		Method:       method,
		PreSharedKey: spec.PreSharedKey,
		Password:     spec.Password,
		Users:        users,
		Backend:      spec.Backend,
		Guard:        spec.Guard,
	})
}

func decodeServerPSK(cspec cipherSpec, raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("ss2022: empty pre-shared key")
	}
	if strings.Contains(raw, ":") {
		parts := strings.Split(raw, ":")
		raw = parts[len(parts)-1]
	}
	psk, err := decodeBase64Flexible(raw)
	if err != nil {
		return nil, fmt.Errorf("ss2022: decode base64 psk: %w", err)
	}
	if len(psk) != cspec.keySize {
		return nil, fmt.Errorf("ss2022: invalid psk length %d for %s (want %d)", len(psk), cspec.name, cspec.keySize)
	}
	return psk, nil
}

func buildSSUsers(cspec cipherSpec, rawPSK, rawPassword string, rawUsers []inbound.UserSpec) ([]ssUserEntry, error) {
	primaryRaw := strings.TrimSpace(rawPSK)
	if primaryRaw == "" {
		primaryRaw = strings.TrimSpace(rawPassword)
	}

	var primaryPSK []byte
	if primaryRaw != "" {
		var err error
		primaryPSK, err = decodeServerPSK(cspec, primaryRaw)
		if err != nil {
			return nil, err
		}
	}

	if len(rawUsers) == 0 {
		if primaryPSK == nil {
			return nil, errors.New("ss2022: empty pre-shared key")
		}
		return []ssUserEntry{{id: "ss2022", psk: primaryPSK}}, nil
	}

	entries := make([]ssUserEntry, 0, len(rawUsers))
	for i, u := range rawUsers {
		uRaw := strings.TrimSpace(u.Password)
		if uRaw == "" {
			uRaw = strings.TrimSpace(u.Token)
		}
		var uPSK []byte
		if uRaw != "" {
			var err error
			uPSK, err = decodeServerPSK(cspec, uRaw)
			if err != nil {
				return nil, fmt.Errorf("ss2022: user %d: %w", i, err)
			}
		} else if primaryPSK != nil {
			uPSK = primaryPSK
		} else {
			return nil, fmt.Errorf("ss2022: user %d has empty pre-shared key", i)
		}

		id := strings.TrimSpace(u.ID)
		if id == "" {
			id = strings.TrimSpace(u.Username)
		}
		if id == "" {
			if len(rawUsers) == 1 {
				id = "ss2022"
			} else {
				id = fmt.Sprintf("user-%d", i)
			}
		}
		entries = append(entries, ssUserEntry{
			id:   id,
			psk:  uPSK,
			tags: maps.Clone(u.Tags),
		})
	}
	return entries, nil
}

// Serve accepts TCP connections on ln and automatically binds a companion UDP
// PacketConn on ln.Addr().String() unless ServePacket has already bound one.
func (s *Server) Serve(ln net.Listener) error {
	if s.backend == nil {
		return inbound.ErrNilBackend
	}
	if ln == nil {
		return errors.New("ss2022: nil listener")
	}

	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return nil
	}
	if s.baseCtx == nil {
		s.baseCtx, s.cancel = context.WithCancel(context.Background())
	}
	baseCtx := s.baseCtx
	if s.listeners == nil {
		s.listeners = make(map[net.Listener]struct{})
	}
	s.listeners[ln] = struct{}{}
	needAutoUDP := len(s.packetConns) == 0
	s.mu.Unlock()

	var autoPC net.PacketConn
	if needAutoUDP {
		if _, _, splitErr := net.SplitHostPort(ln.Addr().String()); splitErr == nil {
			pc, err := net.ListenPacket("udp", ln.Addr().String())
			if err != nil {
				s.mu.Lock()
				delete(s.listeners, ln)
				s.mu.Unlock()
				return err
			}
			s.mu.Lock()
			if s.closed.Load() {
				delete(s.listeners, ln)
				s.mu.Unlock()
				_ = pc.Close()
				return nil
			}
			if s.packetConns == nil {
				s.packetConns = make(map[net.PacketConn]struct{})
			}
			s.packetConns[pc] = struct{}{}
			if s.udpAddr == nil {
				s.udpAddr = pc.LocalAddr()
			}
			autoPC = pc
			s.activeWg.Add(1)
			s.mu.Unlock()
			go func() {
				defer s.activeWg.Done()
				_ = s.runPacketLoop(baseCtx, pc)
			}()
		}
	}

	defer func() {
		if autoPC != nil {
			s.unregisterPacketConn(autoPC)
			_ = autoPC.Close()
		}
		s.mu.Lock()
		delete(s.listeners, ln)
		s.mu.Unlock()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.mu.Lock()
		if s.closed.Load() {
			s.mu.Unlock()
			_ = conn.Close()
			return nil
		}
		s.activeWg.Add(1)
		s.mu.Unlock()
		go func(c net.Conn) {
			defer s.activeWg.Done()
			s.handleTCPConn(baseCtx, c)
		}(conn)
	}
}

// ServePacket runs the Shadowsocks 2022 UDP relay loop on pc until pc is closed
// or Shutdown is called.
func (s *Server) ServePacket(pc net.PacketConn) error {
	if s.backend == nil {
		return inbound.ErrNilBackend
	}
	if pc == nil {
		return errors.New("ss2022: nil packet conn")
	}
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return nil
	}
	if s.baseCtx == nil {
		s.baseCtx, s.cancel = context.WithCancel(context.Background())
	}
	baseCtx := s.baseCtx
	if s.packetConns == nil {
		s.packetConns = make(map[net.PacketConn]struct{})
	}
	s.packetConns[pc] = struct{}{}
	if s.udpAddr == nil {
		s.udpAddr = pc.LocalAddr()
	}
	s.mu.Unlock()

	defer s.unregisterPacketConn(pc)

	return s.runPacketLoop(baseCtx, pc)
}

// UDPAddr returns the bound UDP local address, or nil if no PacketConn is active.
func (s *Server) UDPAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udpAddr
}

func (s *Server) registerPacketConn(pc net.PacketConn) {
	s.mu.Lock()
	if s.packetConns == nil {
		s.packetConns = make(map[net.PacketConn]struct{})
	}
	s.packetConns[pc] = struct{}{}
	if s.udpAddr == nil {
		s.udpAddr = pc.LocalAddr()
	}
	s.mu.Unlock()
}

func (s *Server) unregisterPacketConn(pc net.PacketConn) {
	s.mu.Lock()
	delete(s.packetConns, pc)
	if len(s.packetConns) == 0 {
		s.udpAddr = nil
	}
	s.mu.Unlock()
}

func (s *Server) ensureLifecycle() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baseCtx == nil {
		s.baseCtx, s.cancel = context.WithCancel(context.Background())
	}
	return s.baseCtx
}

// Shutdown gracefully closes all TCP listeners and UDP PacketConns and waits
// for active sessions until ctx expires.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	s.closed.Store(true)
	for ln := range s.listeners {
		_ = ln.Close()
	}
	for pc := range s.packetConns {
		_ = pc.Close()
	}
	cancel := s.cancel
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	done := make(chan struct{})
	go func() {
		s.activeWg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) handleTCPConn(ctx context.Context, raw net.Conn) {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = raw.Close()
	})
	defer stopCancel()
	defer func() { _ = raw.Close() }()

	_ = raw.SetReadDeadline(time.Now().Add(defaultHandshakeTimeout))

	// 1. Read client request salt + fixed header.
	reqSalt := make([]byte, s.spec.saltSize)
	if _, err := io.ReadFull(raw, reqSalt); err != nil {
		return
	}

	encFixed := make([]byte, tcpHeaderFixedSize+s.aeadOverhead)
	if _, err := io.ReadFull(raw, encFixed); err != nil {
		return
	}

	var (
		rAEAD       cipher.AEAD
		fixed       []byte
		matchedUser ssUserEntry
		matched     bool
		rNonce      [nonceSize]byte
	)
	if tbl := s.users.Load(); tbl != nil {
		for i := range tbl.entries {
			aead, err := deriveSessionAEAD(s.spec, tbl.entries[i].psk, reqSalt)
			if err != nil {
				continue
			}
			plain, err := aead.Open(nil, rNonce[:], encFixed, nil)
			if err == nil {
				rAEAD = aead
				fixed = plain
				matchedUser = tbl.entries[i]
				matched = true
				break
			}
		}
	}
	if !matched {
		return
	}
	incrementNonce(&rNonce)

	if len(fixed) != tcpHeaderFixedSize || fixed[0] != streamTypeClient {
		return
	}
	ts := int64(binary.BigEndian.Uint64(fixed[1:9]))
	if diff := s.nowFunc().Unix() - ts; diff > maxTimestampDrift || diff < -maxTimestampDrift {
		return
	}
	if !s.replay.Add(reqSalt) {
		return
	}

	varLen := int(binary.BigEndian.Uint16(fixed[9:11]))
	if varLen == 0 {
		return
	}

	// 2. Read & decrypt variable header.
	encVar := make([]byte, varLen+rAEAD.Overhead())
	if _, err := io.ReadFull(raw, encVar); err != nil {
		return
	}
	varPlain, err := rAEAD.Open(nil, rNonce[:], encVar, nil)
	if err != nil {
		return
	}
	incrementNonce(&rNonce)

	targetAddr, rest, err := decodeAddr(varPlain)
	if err != nil || len(rest) < 2 {
		return
	}
	padLen := int(binary.BigEndian.Uint16(rest[:2]))
	if len(rest) < 2+padLen {
		return
	}
	initPayload := rest[2+padLen:]

	// 3. Enforce SSRF guard before dialing target.
	targetStr := targetAddr.String()
	if err := s.checkTCPTarget(ctx, targetStr); err != nil {
		return
	}

	subj := pipeline.Subject{
		ID:         matchedUser.id,
		AuthMethod: "ss2022",
		Tags:       maps.Clone(matchedUser.tags),
	}
	if raw != nil && raw.RemoteAddr() != nil {
		ctx = pipeline.WithClientAddr(ctx, raw.RemoteAddr().String())
	}

	targetConn, err := s.backend.DialTarget(ctx, subj, "tcp", targetStr)
	if err != nil {
		return
	}
	defer func() { _ = targetConn.Close() }()

	if len(initPayload) > 0 {
		if err := writeAll(targetConn, initPayload); err != nil {
			return
		}
	}

	srvConn := &serverStreamConn{
		Conn:     raw,
		spec:     s.spec,
		psk:      matchedUser.psk,
		reqSalt:  reqSalt,
		readAEAD: rAEAD,
		rNonce:   rNonce,
		nowFunc:  s.nowFunc,
	}

	_ = raw.SetReadDeadline(time.Time{})
	_ = relayConn(ctx, srvConn, targetConn)
}

type serverStreamConn struct {
	net.Conn
	spec    cipherSpec
	psk     []byte
	reqSalt []byte
	nowFunc func() time.Time

	readMu   sync.Mutex
	readAEAD cipher.AEAD
	rNonce   [nonceSize]byte
	leftover []byte

	writeMu   sync.Mutex
	writeAEAD cipher.AEAD
	wNonce    [nonceSize]byte
}

func (c *serverStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.leftover) > 0 {
		n := copy(p, c.leftover)
		c.leftover = c.leftover[n:]
		return n, nil
	}

	overhead := c.readAEAD.Overhead()
	bufPtr := ss2022StreamBufPool.Get().(*[]byte)
	defer ss2022StreamBufPool.Put(bufPtr)
	scratch := *bufPtr

	for {
		encLen := scratch[:2+overhead]
		if _, err := io.ReadFull(c.Conn, encLen); err != nil {
			return 0, err
		}
		lenPlain, err := c.readAEAD.Open(encLen[:0], c.rNonce[:], encLen, nil)
		if err != nil {
			return 0, fmt.Errorf("ss2022: decrypt chunk length: %w", err)
		}
		incrementNonce(&c.rNonce)

		payloadLen := int(binary.BigEndian.Uint16(lenPlain))
		if payloadLen == 0 {
			continue
		}
		need := payloadLen + overhead
		var encPayload []byte
		if need <= cap(scratch) {
			encPayload = scratch[:need]
		} else {
			encPayload = make([]byte, need)
		}
		if _, err := io.ReadFull(c.Conn, encPayload); err != nil {
			return 0, err
		}
		plain, err := c.readAEAD.Open(encPayload[:0], c.rNonce[:], encPayload, nil)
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
}

func (c *serverStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	out := ss2022WriteBufPool.Get().(*bytes.Buffer)
	out.Reset()
	defer func() {
		if out.Cap() <= 128*1024 {
			out.Reset()
			ss2022WriteBufPool.Put(out)
		}
	}()

	sealPtr := ss2022StreamBufPool.Get().(*[]byte)
	defer ss2022StreamBufPool.Put(sealPtr)
	sealScratch := *sealPtr

	total := 0

	if c.writeAEAD == nil {
		srvSalt := make([]byte, c.spec.saltSize)
		if _, err := rand.Read(srvSalt); err != nil {
			return 0, err
		}
		aead, err := deriveSessionAEAD(c.spec, c.psk, srvSalt)
		if err != nil {
			return 0, err
		}
		c.writeAEAD = aead

		initChunk := p
		if len(initChunk) > maxChunkSize {
			initChunk = p[:maxChunkSize]
		}

		respFixedLen := 1 + 8 + c.spec.saltSize + 2
		respFixed := make([]byte, respFixedLen)
		respFixed[0] = streamTypeServer
		binary.BigEndian.PutUint64(respFixed[1:9], uint64(c.nowFunc().Unix()))
		copy(respFixed[9:9+c.spec.saltSize], c.reqSalt)
		binary.BigEndian.PutUint16(respFixed[9+c.spec.saltSize:], uint16(len(initChunk)))

		out.Write(srvSalt)
		out.Write(aead.Seal(sealScratch[:0], c.wNonce[:], respFixed, nil))
		incrementNonce(&c.wNonce)

		if len(initChunk) > 0 {
			sealed := aead.Seal(sealScratch[:0], c.wNonce[:], initChunk, nil)
			out.Write(sealed)
			incrementNonce(&c.wNonce)
			total += len(initChunk)
			p = p[len(initChunk):]
		}
	}

	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunkSize {
			chunk = p[:maxChunkSize]
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(chunk)))
		out.Write(c.writeAEAD.Seal(sealScratch[:0], c.wNonce[:], lenBuf[:], nil))
		incrementNonce(&c.wNonce)

		out.Write(c.writeAEAD.Seal(sealScratch[:0], c.wNonce[:], chunk, nil))
		incrementNonce(&c.wNonce)

		total += len(chunk)
		p = p[len(chunk):]
	}

	if out.Len() > 0 {
		if _, err := c.Conn.Write(out.Bytes()); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (c *serverStreamConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type udpSessionKey struct {
	clientAddr string
	sessionID  uint64
}

type udpSession struct {
	key         udpSessionKey
	outPkt      net.PacketConn
	clientAddr  net.Addr
	clientSID   uint64
	serverSID   uint64
	serverPktID atomic.Uint64
	psk         []byte
	lastActive  atomic.Int64
}

type udpReplayWindow struct {
	initialized bool
	maxID       uint64
	bitmap      [udpReplayWindowWords]uint64
	lastSeen    int64
}

func (w *udpReplayWindow) checkAndAdd(packetID uint64, nowUnix int64) bool {
	if !w.initialized {
		w.initialized = true
		w.maxID = packetID
		w.bitmap[0] = 1
		w.lastSeen = nowUnix
		return true
	}

	if packetID > w.maxID {
		shift := packetID - w.maxID
		w.shiftLeft(shift)
		w.bitmap[0] |= 1
		w.maxID = packetID
		w.lastSeen = nowUnix
		return true
	}

	diff := w.maxID - packetID
	if diff >= udpReplayWindowSize {
		return false
	}
	word := diff / 64
	bit := uint64(1) << (diff % 64)
	if (w.bitmap[word] & bit) != 0 {
		return false
	}
	w.bitmap[word] |= bit
	w.lastSeen = nowUnix
	return true
}

func (w *udpReplayWindow) shiftLeft(shift uint64) {
	if shift >= udpReplayWindowSize {
		w.bitmap = [udpReplayWindowWords]uint64{}
		return
	}
	wordShift := int(shift / 64)
	bitShift := shift % 64
	var next [udpReplayWindowWords]uint64
	for i := wordShift; i < udpReplayWindowWords; i++ {
		next[i] = w.bitmap[i-wordShift] << bitShift
		if bitShift > 0 && i-wordShift-1 >= 0 {
			next[i] |= w.bitmap[i-wordShift-1] >> (64 - bitShift)
		}
	}
	w.bitmap = next
}

type udpReplayMap struct {
	mu      sync.Mutex
	windows map[uint64]*udpReplayWindow
}

func newUDPReplayMap() *udpReplayMap {
	return &udpReplayMap{
		windows: make(map[uint64]*udpReplayWindow),
	}
}

func (m *udpReplayMap) Allow(sessionID, packetID uint64, nowUnix int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.windows) >= maxReplaySessions {
		cutoff := nowUnix - 2*maxTimestampDrift
		for sid, w := range m.windows {
			if w.lastSeen < cutoff {
				delete(m.windows, sid)
			}
		}
	}
	w, ok := m.windows[sessionID]
	if !ok {
		if len(m.windows) >= maxReplaySessions {
			return false
		}
		w = &udpReplayWindow{}
		m.windows[sessionID] = w
	}
	return w.checkAndAdd(packetID, nowUnix)
}

func (m *udpReplayMap) Prune(olderThan int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for sid, w := range m.windows {
		if w.lastSeen < olderThan {
			delete(m.windows, sid)
		}
	}
}

func (s *Server) runPacketLoop(ctx context.Context, pc net.PacketConn) error {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = pc.Close()
	})
	defer stopCancel()

	var (
		sessMu   sync.Mutex
		sessions = make(map[udpSessionKey]*udpSession)
		sessWg   sync.WaitGroup
	)
	replayMap := newUDPReplayMap()

	loopCtx, cancelLoop := context.WithCancel(ctx)
	defer cancelLoop()

	sessWg.Add(1)
	go func() {
		defer sessWg.Done()
		ticker := time.NewTicker(udpCleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				now := s.nowFunc()
				cutoff := now.Add(-udpSessionIdleTimeout).UnixNano()
				sessMu.Lock()
				for k, sess := range sessions {
					if sess.lastActive.Load() < cutoff {
						_ = sess.outPkt.Close()
						delete(sessions, k)
					}
				}
				sessMu.Unlock()
				replayMap.Prune(now.Unix() - 2*maxTimestampDrift)
			}
		}
	}()

	type udpPacketJob struct {
		bufPtr     *[]byte
		n          int
		clientAddr net.Addr
	}
	pktQueue := make(chan udpPacketJob, udpPacketQueueSize)

	processPacket := func(job udpPacketJob) {
		defer ss2022UDPBufPool.Put(job.bufPtr)
		pkt := (*job.bufPtr)[:job.n]
		clientAddr := job.clientAddr

		var (
			clientSID   uint64
			packetID    uint64
			body        []byte
			matchedUser ssUserEntry
			opened      bool
		)
		if tbl := s.users.Load(); tbl != nil {
			for i := range tbl.entries {
				sid, pid, b, openErr := openUDPPacket(s.spec, tbl.entries[i].psk, pkt)
				if openErr == nil {
					clientSID = sid
					packetID = pid
					body = b
					matchedUser = tbl.entries[i]
					opened = true
					break
				}
			}
		}
		if !opened {
			return
		}

		if len(body) < 1+8+2 || body[0] != streamTypeClient {
			return
		}
		now := s.nowFunc()
		ts := int64(binary.BigEndian.Uint64(body[1:9]))
		if diff := now.Unix() - ts; diff > maxTimestampDrift || diff < -maxTimestampDrift {
			return
		}
		if !replayMap.Allow(clientSID, packetID, now.Unix()) {
			return
		}

		padLen := int(binary.BigEndian.Uint16(body[9:11]))
		if len(body) < 11+padLen {
			return
		}
		dstAddr, payload, err := decodeAddr(body[11+padLen:])
		if err != nil {
			return
		}

		resolvedDst, err := s.resolveAndCheckUDPTarget(loopCtx, dstAddr)
		if err != nil {
			return
		}

		key := udpSessionKey{
			clientAddr: clientAddr.String(),
			sessionID:  clientSID,
		}

		sessMu.Lock()
		sess, exists := sessions[key]
		if exists {
			sess.lastActive.Store(now.UnixNano())
			sessMu.Unlock()
		} else {
			sessMu.Unlock()
			subj := pipeline.Subject{
				ID:         matchedUser.id,
				AuthMethod: "ss2022",
				Tags:       maps.Clone(matchedUser.tags),
			}
			dialCtx := loopCtx
			if clientAddr != nil {
				dialCtx = pipeline.WithClientAddr(dialCtx, clientAddr.String())
			}
			outPkt, dialErr := s.backend.DialPacket(dialCtx, subj)
			if dialErr != nil {
				return
			}
			var srvSIDBuf [8]byte
			if _, randErr := rand.Read(srvSIDBuf[:]); randErr != nil {
				_ = outPkt.Close()
				return
			}
			newSess := &udpSession{
				key:        key,
				outPkt:     outPkt,
				clientAddr: clientAddr,
				clientSID:  clientSID,
				serverSID:  binary.BigEndian.Uint64(srvSIDBuf[:]),
				psk:        matchedUser.psk,
			}
			newSess.lastActive.Store(now.UnixNano())

			sessMu.Lock()
			if existing, ok := sessions[key]; ok {
				sess = existing
				sess.lastActive.Store(now.UnixNano())
				sessMu.Unlock()
				_ = outPkt.Close()
			} else {
				sess = newSess
				sessions[key] = sess
				sessWg.Add(1)
				sessMu.Unlock()
				go s.relayUDPReplies(loopCtx, pc, sess, &sessMu, sessions, &sessWg)
			}
		}

		_, _ = sess.outPkt.WriteTo(payload, resolvedDst)
	}

	var workerWg sync.WaitGroup
	for w := 0; w < udpPacketWorkers; w++ {
		workerWg.Add(1)
		go func() {
			defer workerWg.Done()
			for job := range pktQueue {
				processPacket(job)
			}
		}()
	}

	defer func() {
		close(pktQueue)
		workerWg.Wait()
		cancelLoop()
		sessMu.Lock()
		for k, sess := range sessions {
			_ = sess.outPkt.Close()
			delete(sessions, k)
		}
		sessMu.Unlock()
		sessWg.Wait()
	}()

	for {
		bufPtr := ss2022UDPBufPool.Get().(*[]byte)
		n, clientAddr, err := pc.ReadFrom(*bufPtr)
		if err != nil {
			ss2022UDPBufPool.Put(bufPtr)
			if s.closed.Load() || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case pktQueue <- udpPacketJob{bufPtr: bufPtr, n: n, clientAddr: clientAddr}:
		default:
			ss2022UDPBufPool.Put(bufPtr)
		}
	}
}

func (s *Server) relayUDPReplies(
	ctx context.Context,
	pc net.PacketConn,
	sess *udpSession,
	sessMu *sync.Mutex,
	sessions map[udpSessionKey]*udpSession,
	wg *sync.WaitGroup,
) {
	defer wg.Done()
	defer func() {
		_ = sess.outPkt.Close()
		sessMu.Lock()
		if cur, ok := sessions[sess.key]; ok && cur == sess {
			delete(sessions, sess.key)
		}
		sessMu.Unlock()
	}()

	bufPtr := ss2022UDPBufPool.Get().(*[]byte)
	defer ss2022UDPBufPool.Put(bufPtr)
	buf := *bufPtr

	respBody := ss2022WriteBufPool.Get().(*bytes.Buffer)
	defer func() {
		if respBody.Cap() <= 128*1024 {
			respBody.Reset()
			ss2022WriteBufPool.Put(respBody)
		}
	}()

	for {
		n, srcAddr, err := sess.outPkt.ReadFrom(buf)
		if err != nil || ctx.Err() != nil {
			return
		}
		if srcAddr == nil {
			continue
		}
		hdr, err := encodeAddr(srcAddr.String())
		if err != nil {
			continue
		}

		now := s.nowFunc()
		sess.lastActive.Store(now.UnixNano())

		respBody.Reset()
		respBody.WriteByte(streamTypeServer)
		var tsBuf [8]byte
		binary.BigEndian.PutUint64(tsBuf[:], uint64(now.Unix()))
		respBody.Write(tsBuf[:])
		var sidBuf [8]byte
		binary.BigEndian.PutUint64(sidBuf[:], sess.clientSID)
		respBody.Write(sidBuf[:])
		var padBuf [2]byte
		binary.BigEndian.PutUint16(padBuf[:], udpPaddingSize)
		respBody.Write(padBuf[:])
		respBody.Write(hdr)
		respBody.Write(buf[:n])

		pktID := sess.serverPktID.Add(1) - 1
		respPkt, err := sealUDPPacket(s.spec, sess.psk, sess.serverSID, pktID, respBody.Bytes())
		if err != nil {
			continue
		}
		_, _ = pc.WriteTo(respPkt, sess.clientAddr)
	}
}

func (s *Server) checkTCPTarget(ctx context.Context, targetAddr string) error {
	if s.guard == nil {
		return nil
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return fmt.Errorf("%w: invalid target address %q", ssrf.ErrBlocked, targetAddr)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return fmt.Errorf("%w: invalid target port in %q", ssrf.ErrBlocked, targetAddr)
	}
	port := uint16(portNum)
	if s.guard.HasDeniedPort(port) {
		return fmt.Errorf("%w: port %d blocked by policy", ssrf.ErrBlocked, port)
	}

	host = strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		return s.guard.CheckAddrPort(netip.AddrPortFrom(ip.Unmap(), port))
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return s.guard.CheckAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port))
	}

	if ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host); err == nil {
		for _, ip := range ips {
			if err := s.guard.CheckAddrPort(netip.AddrPortFrom(ip.Unmap(), port)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) resolveAndCheckUDPTarget(ctx context.Context, dst net.Addr) (net.Addr, error) {
	if u, ok := dst.(*net.UDPAddr); ok && u != nil {
		if s.guard != nil {
			ip, ok := netip.AddrFromSlice(u.IP)
			if !ok {
				return nil, fmt.Errorf("%w: invalid udp ip", ssrf.ErrBlocked)
			}
			if err := s.guard.CheckAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(u.Port))); err != nil {
				return nil, err
			}
		}
		return u, nil
	}

	host, portStr, err := net.SplitHostPort(dst.String())
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	port := uint16(portNum)
	host = strings.Trim(host, "[]")

	if s.guard != nil && s.guard.HasDeniedPort(port) {
		return nil, fmt.Errorf("%w: port %d blocked by policy", ssrf.ErrBlocked, port)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if s.guard != nil {
			if err := s.guard.CheckAddrPort(netip.AddrPortFrom(ip, port)); err != nil {
				return nil, err
			}
		}
		return &net.UDPAddr{IP: ip.AsSlice(), Port: int(port)}, nil
	}
	if s.guard != nil && (strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost")) {
		if err := s.guard.CheckAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port)); err != nil {
			return nil, err
		}
	}

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		if s.guard != nil {
			return nil, fmt.Errorf("%w: cannot resolve udp target %q", ssrf.ErrBlocked, host)
		}
		return dst, nil
	}
	for _, ip := range ips {
		if s.guard != nil {
			if err := s.guard.CheckAddrPort(netip.AddrPortFrom(ip.Unmap(), port)); err != nil {
				return nil, err
			}
		}
	}
	return &net.UDPAddr{IP: ips[0].Unmap().AsSlice(), Port: int(port)}, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

var serverRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func relayConn(ctx context.Context, a, b net.Conn) error {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stopCancel()

	done := make(chan error, 1)
	go func() {
		bufPtr := serverRelayBufPool.Get().(*[]byte)
		_, err := io.CopyBuffer(b, a, *bufPtr)
		serverRelayBufPool.Put(bufPtr)
		closeWriteConn(b)
		done <- err
	}()

	bufPtr := serverRelayBufPool.Get().(*[]byte)
	_, errB := io.CopyBuffer(a, b, *bufPtr)
	serverRelayBufPool.Put(bufPtr)
	closeWriteConn(a)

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

func closeWriteConn(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
