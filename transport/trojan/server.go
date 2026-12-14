package trojan

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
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
	wsGUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxControlFrame = 125
	wsMaxPayloadSize  = 64 * 1024 * 1024

	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA

	defaultFallbackTimeout = 10 * time.Second
)

// RegisterInbound registers the "trojan" inbound listener factory on reg.
func RegisterInbound(reg *inbound.Registry) {
	if reg == nil {
		return
	}
	reg.Register("trojan", func(spec inbound.Spec) (inbound.ListenerServer, error) {
		return NewServerFromSpec(spec)
	})
}

// ServerUser defines an authorized Trojan user credential and optional metadata tags.
type ServerUser struct {
	ID       string
	Password string
	Tags     map[string]string
}

// ServerConfig configures an inbound Trojan Server.
type ServerConfig struct {
	Users     []ServerUser
	Password  string // single password shorthand if Users is empty
	TLS       *inbound.TLSSpec
	Fallback  *inbound.FallbackSpec
	Transport *inbound.TransportSpec // supports ""/"tcp" and "ws"
	Backend   inbound.Backend
	Guard     *ssrf.Guard
}

type serverUserEntry struct {
	id     string
	keyHex [56]byte
	tags   map[string]string
}

type trojanUserTable struct {
	byKey map[[56]byte]serverUserEntry
}

// Server is an inbound Trojan proxy server implementing inbound.ListenerServer.
type Server struct {
	backend   inbound.Backend
	guard     *ssrf.Guard
	users     atomic.Pointer[trojanUserTable]
	tlsCfg    *tls.Config
	transport string
	wsPath    string
	fallback  *inbound.FallbackSpec

	mu        sync.Mutex
	listeners map[net.Listener]struct{}
	baseCtx   context.Context
	cancel    context.CancelFunc
	activeWg  sync.WaitGroup
	closed    atomic.Bool
}

// NewServer constructs an inbound Trojan Server from cfg.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Backend == nil {
		return nil, inbound.ErrNilBackend
	}

	users, err := buildServerUsers(cfg.Users, cfg.Password)
	if err != nil {
		return nil, err
	}

	tr := ""
	wsPath := ""
	if cfg.Transport != nil {
		tr = strings.ToLower(strings.TrimSpace(cfg.Transport.Type))
		if tr != "" && tr != "tcp" && tr != "ws" {
			return nil, fmt.Errorf("trojan: unsupported transport %q", cfg.Transport.Type)
		}
		if p := strings.TrimSpace(cfg.Transport.Path); p != "" {
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			wsPath = p
		}
	}

	var tlsCfg *tls.Config
	if cfg.TLS != nil {
		hasCert := strings.TrimSpace(cfg.TLS.CertPEM) != "" || strings.TrimSpace(cfg.TLS.CertPath) != ""
		if cfg.TLS.Enabled || hasCert {
			tlsCfg, err = buildServerTLSConfig(cfg.TLS)
			if err != nil {
				return nil, err
			}
		}
	}

	var fbCopy *inbound.FallbackSpec
	if cfg.Fallback != nil {
		cp := *cfg.Fallback
		fbCopy = &cp
	}

	srv := &Server{
		backend:   cfg.Backend,
		guard:     cfg.Guard,
		tlsCfg:    tlsCfg,
		transport: tr,
		wsPath:    wsPath,
		fallback:  fbCopy,
	}
	srv.users.Store(newTrojanUserTable(users))
	return srv, nil
}

func newTrojanUserTable(users []serverUserEntry) *trojanUserTable {
	byKey := make(map[[56]byte]serverUserEntry, len(users))
	for _, u := range users {
		if _, exists := byKey[u.keyHex]; !exists {
			byKey[u.keyHex] = u
		}
	}
	return &trojanUserTable{byKey: byKey}
}

// UpdateUsers atomically replaces the active Trojan user table on s.
func (s *Server) UpdateUsers(cfg inbound.UserUpdateConfig) error {
	if s == nil {
		return nil
	}
	if len(cfg.Users) == 0 && cfg.Password == "" {
		s.users.Store(&trojanUserTable{byKey: make(map[[56]byte]serverUserEntry)})
		return nil
	}
	raw := make([]ServerUser, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		raw = append(raw, ServerUser{
			ID:       u.ID,
			Password: u.Password,
		})
	}
	entries, err := buildServerUsers(raw, cfg.Password)
	if err != nil {
		return err
	}
	s.users.Store(newTrojanUserTable(entries))
	return nil
}

// NewServerFromSpec constructs an inbound Trojan Server from an inbound.Spec.
func NewServerFromSpec(spec inbound.Spec) (*Server, error) {
	rawUsers := spec.Users
	if len(rawUsers) == 0 && spec.Auth != nil {
		rawUsers = spec.Auth.Users
	}
	var users []ServerUser
	if len(rawUsers) > 0 {
		users = make([]ServerUser, 0, len(rawUsers))
		for _, u := range rawUsers {
			id := strings.TrimSpace(u.ID)
			if id == "" {
				id = strings.TrimSpace(u.Username)
			}
			pw := u.Password
			if pw == "" {
				pw = u.Token
			}
			users = append(users, ServerUser{
				ID:       id,
				Password: pw,
				Tags:     maps.Clone(u.Tags),
			})
		}
	}

	return NewServer(ServerConfig{
		Users:     users,
		Password:  spec.Password,
		TLS:       spec.TLS,
		Fallback:  spec.Fallback,
		Transport: spec.Transport,
		Backend:   spec.Backend,
		Guard:     spec.Guard,
	})
}

func buildServerUsers(raw []ServerUser, singlePassword string) ([]serverUserEntry, error) {
	if len(raw) == 0 {
		if singlePassword == "" {
			return nil, errors.New("trojan: at least one user or password is required")
		}
		raw = []ServerUser{{ID: "trojan", Password: singlePassword}}
	}

	entries := make([]serverUserEntry, 0, len(raw))
	for i, u := range raw {
		if u.Password == "" {
			return nil, fmt.Errorf("trojan: user %d has empty password", i)
		}
		id := strings.TrimSpace(u.ID)
		if id == "" {
			if len(raw) == 1 {
				id = "trojan"
			} else {
				id = fmt.Sprintf("user-%d", i)
			}
		}
		sum := sha256.Sum224([]byte(u.Password))
		hexStr := fmt.Sprintf("%x", sum)
		var entry serverUserEntry
		entry.id = id
		copy(entry.keyHex[:], hexStr)
		entry.tags = maps.Clone(u.Tags)
		entries = append(entries, entry)
	}
	return entries, nil
}

func buildServerTLSConfig(spec *inbound.TLSSpec) (*tls.Config, error) {
	var cert tls.Certificate
	var err error
	hasPEM := strings.TrimSpace(spec.CertPEM) != "" || strings.TrimSpace(spec.KeyPEM) != ""
	hasPath := strings.TrimSpace(spec.CertPath) != "" || strings.TrimSpace(spec.KeyPath) != ""

	switch {
	case hasPEM:
		cert, err = tls.X509KeyPair([]byte(spec.CertPEM), []byte(spec.KeyPEM))
	case hasPath:
		cert, err = tls.LoadX509KeyPair(spec.CertPath, spec.KeyPath)
	default:
		return nil, errors.New("trojan: tls enabled but no certificate configured")
	}
	if err != nil {
		return nil, fmt.Errorf("trojan: load tls certificate: %w", err)
	}

	minVer := uint16(tls.VersionTLS12)
	switch strings.ToLower(strings.TrimSpace(spec.MinVersion)) {
	case "", "1.2", "tls1.2":
		minVer = tls.VersionTLS12
	case "1.3", "tls1.3":
		minVer = tls.VersionTLS13
	default:
		return nil, fmt.Errorf("trojan: unsupported tls min_version %q", spec.MinVersion)
	}

	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
	}
	if len(spec.ALPN) > 0 {
		cfg.NextProtos = append([]string(nil), spec.ALPN...)
	}

	var caPEM []byte
	if strings.TrimSpace(spec.ClientCAPEM) != "" {
		caPEM = []byte(spec.ClientCAPEM)
	} else if strings.TrimSpace(spec.ClientCA) != "" {
		caPEM, err = os.ReadFile(spec.ClientCA)
		if err != nil {
			return nil, fmt.Errorf("trojan: read client ca %q: %w", spec.ClientCA, err)
		}
	}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("trojan: invalid client CA PEM")
		}
		cfg.ClientCAs = pool
		if spec.RequireClientCert {
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else {
			cfg.ClientAuth = tls.VerifyClientCertIfGiven
		}
	} else if spec.RequireClientCert {
		return nil, errors.New("trojan: RequireClientCert requires ClientCA or ClientCAPEM")
	}

	return cfg, nil
}

// Serve accepts incoming connections on ln and serves Trojan sessions until ln
// is closed or Shutdown is called.
func (s *Server) Serve(ln net.Listener) error {
	if s.backend == nil {
		return inbound.ErrNilBackend
	}
	if s.closed.Load() {
		return net.ErrClosed
	}

	baseCtx := s.ensureLifecycle()

	s.mu.Lock()
	if s.listeners == nil {
		s.listeners = make(map[net.Listener]struct{})
	}
	s.listeners[ln] = struct{}{}
	s.mu.Unlock()

	defer func() {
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
		s.activeWg.Add(1)
		go func(c net.Conn) {
			defer s.activeWg.Done()
			s.handleConn(baseCtx, c)
		}(conn)
	}
}

func (s *Server) ensureLifecycle() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baseCtx == nil {
		s.baseCtx, s.cancel = context.WithCancel(context.Background())
	}
	return s.baseCtx
}

// Shutdown gracefully closes all active listeners and waits for active sessions
// until ctx expires.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.closed.Store(true)

	s.mu.Lock()
	for ln := range s.listeners {
		_ = ln.Close()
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

func (s *Server) handleConn(ctx context.Context, raw net.Conn) {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = raw.Close()
	})
	defer stopCancel()

	cur := raw
	defer func() { _ = cur.Close() }()

	_ = cur.SetReadDeadline(time.Now().Add(10 * time.Second))

	if s.tlsCfg != nil {
		tlsConn := tls.Server(cur, s.tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return
		}
		cur = tlsConn
	}

	if s.transport == "ws" {
		wsConn, handledFallback := s.upgradeWebSocket(ctx, cur)
		if handledFallback || wsConn == nil {
			return
		}
		cur = wsConn
	}

	rr := &recordingReader{r: cur}
	br := bufio.NewReader(rr)

	var pwBuf [58]byte
	pwLen := 0
	validFormat := true
	for pwLen < len(pwBuf) && validFormat {
		b, err := br.ReadByte()
		if err != nil {
			validFormat = false
			break
		}
		pwBuf[pwLen] = b
		if pwLen < 56 {
			if !isHexByte(b) {
				validFormat = false
			}
		} else if pwLen == 56 && b != '\r' {
			validFormat = false
		} else if pwLen == 57 && b != '\n' {
			validFormat = false
		}
		pwLen++
	}

	if !validFormat || pwLen != len(pwBuf) {
		s.handleFallback(ctx, cur, rr.buf)
		return
	}

	user, ok := s.authenticate(pwBuf[:56])
	if !ok {
		s.handleFallback(ctx, cur, rr.buf)
		return
	}

	cmd, err := br.ReadByte()
	if err != nil || (cmd != cmdConnect && cmd != cmdUDPAssociate) {
		s.handleFallback(ctx, cur, rr.buf)
		return
	}

	targetAddr, err := readSocks5Addr(br)
	if err != nil {
		s.handleFallback(ctx, cur, rr.buf)
		return
	}

	var crlf [2]byte
	if _, err := io.ReadFull(br, crlf[:]); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
		s.handleFallback(ctx, cur, rr.buf)
		return
	}

	// Valid Trojan header parsed; release replay buffer and clear handshake deadline.
	rr.buf = nil
	_ = cur.SetReadDeadline(time.Time{})

	subj := pipeline.Subject{
		ID:         user.id,
		AuthMethod: "trojan",
		Tags:       maps.Clone(user.tags),
	}
	if cur != nil && cur.RemoteAddr() != nil {
		ctx = pipeline.WithClientAddr(ctx, cur.RemoteAddr().String())
	}

	stream := &bufferedConn{Conn: cur, br: br}

	switch cmd {
	case cmdConnect:
		targetStr := targetAddr.String()
		if err := s.checkTCPTarget(ctx, targetStr); err != nil {
			return
		}
		targetConn, err := s.backend.DialTarget(ctx, subj, "tcp", targetStr)
		if err != nil {
			return
		}
		_ = relayConn(ctx, stream, targetConn)

	case cmdUDPAssociate:
		s.serveUDP(ctx, stream, subj)
	}
}

func (s *Server) authenticate(candidate []byte) (serverUserEntry, bool) {
	if len(candidate) != 56 {
		return serverUserEntry{}, false
	}
	var lower [56]byte
	for i, b := range candidate {
		if b >= 'A' && b <= 'F' {
			lower[i] = b + ('a' - 'A')
		} else {
			lower[i] = b
		}
	}

	tbl := s.users.Load()
	if tbl == nil {
		return serverUserEntry{}, false
	}
	entry, ok := tbl.byKey[lower]
	return entry, ok
}

func (s *Server) handleFallback(ctx context.Context, client net.Conn, replay []byte) {
	fb := s.fallback
	if fb == nil {
		return
	}

	if addr := strings.TrimSpace(fb.Addr); addr != "" {
		dialer := net.Dialer{Timeout: defaultFallbackTimeout}
		fbConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return
		}
		if fb.TLS {
			serverName := strings.TrimSpace(fb.ServerName)
			if serverName == "" {
				if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
					serverName = strings.Trim(h, "[]")
				}
			}
			tlsFB := tls.Client(fbConn, &tls.Config{
				ServerName: serverName,
				MinVersion: tls.VersionTLS12,
			})
			if err := tlsFB.HandshakeContext(ctx); err != nil {
				_ = fbConn.Close()
				return
			}
			fbConn = tlsFB
		}
		if len(replay) > 0 {
			if _, err := fbConn.Write(replay); err != nil {
				_ = fbConn.Close()
				return
			}
		}
		_ = relayConn(ctx, client, fbConn)
		return
	}

	if fb.StaticHTML != "" {
		status := fb.StatusCode
		if status <= 0 {
			status = http.StatusOK
		}
		statusText := http.StatusText(status)
		if statusText == "" {
			statusText = "OK"
		}
		resp := fmt.Sprintf(
			"HTTP/1.1 %d %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			status, statusText, len(fb.StaticHTML), fb.StaticHTML,
		)
		_, _ = io.WriteString(client, resp)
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

func (s *Server) serveUDP(ctx context.Context, stream *bufferedConn, subj pipeline.Subject) {
	outPkt, err := s.backend.DialPacket(ctx, subj)
	if err != nil {
		return
	}
	defer outPkt.Close()

	udpCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stopWatch := context.AfterFunc(udpCtx, func() {
		_ = stream.Close()
		_ = outPkt.Close()
	})
	defer stopWatch()

	var wg sync.WaitGroup
	wg.Add(1)
	// Target -> Client
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, 65535)
		for {
			n, srcAddr, err := outPkt.ReadFrom(buf)
			if err != nil {
				return
			}
			if srcAddr == nil {
				continue
			}
			encAddr, err := encodeSocks5Addr(srcAddr.String())
			if err != nil {
				continue
			}
			frame := make([]byte, 0, len(encAddr)+4+n)
			frame = append(frame, encAddr...)
			var lenBuf [2]byte
			binary.BigEndian.PutUint16(lenBuf[:], uint16(n))
			frame = append(frame, lenBuf[:]...)
			frame = append(frame, '\r', '\n')
			frame = append(frame, buf[:n]...)
			if _, err := stream.Write(frame); err != nil {
				return
			}
		}
	}()

	// Client -> Target
	for {
		dstAddr, err := readSocks5Addr(stream)
		if err != nil {
			break
		}
		var lenCRLF [4]byte
		if _, err := io.ReadFull(stream, lenCRLF[:]); err != nil {
			break
		}
		if lenCRLF[2] != '\r' || lenCRLF[3] != '\n' {
			break
		}
		plen := int(binary.BigEndian.Uint16(lenCRLF[:2]))
		payload := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(stream, payload); err != nil {
				break
			}
		}

		resolvedAddr, err := s.resolveAndCheckUDPTarget(udpCtx, dstAddr)
		if err != nil {
			continue
		}
		if _, err := outPkt.WriteTo(payload, resolvedAddr); err != nil {
			if udpCtx.Err() != nil {
				break
			}
		}
	}

	cancel()
	_ = stream.Close()
	_ = outPkt.Close()
	wg.Wait()
}

func (s *Server) upgradeWebSocket(ctx context.Context, conn net.Conn) (net.Conn, bool) {
	rr := &recordingReader{r: conn}
	br := bufio.NewReader(rr)
	req, err := http.ReadRequest(br)
	if err != nil {
		if len(rr.buf) > 0 && s.fallback != nil {
			s.handleFallback(ctx, conn, rr.buf)
			return nil, true
		}
		return nil, false
	}
	if req.Body != nil {
		_ = req.Body.Close()
	}

	wsKey := strings.TrimSpace(req.Header.Get("Sec-WebSocket-Key"))
	validWS := strings.EqualFold(req.Method, http.MethodGet) &&
		headerContainsToken(req.Header.Get("Connection"), "upgrade") &&
		strings.EqualFold(req.Header.Get("Upgrade"), "websocket") &&
		wsKey != "" &&
		(s.wsPath == "" || req.URL.Path == s.wsPath)

	if !validWS {
		if s.fallback != nil && (strings.TrimSpace(s.fallback.Addr) != "" || s.fallback.StaticHTML != "") {
			s.handleFallback(ctx, conn, rr.buf)
			return nil, true
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return nil, false
	}

	h := sha1.New()
	_, _ = io.WriteString(h, wsKey+wsGUID)
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		return nil, false
	}

	return &wsServerConn{
		conn: conn,
		br:   br,
	}, false
}

type wsServerConn struct {
	conn net.Conn
	br   *bufio.Reader

	readMu  sync.Mutex
	readBuf []byte
	inFrag  bool
	peerEOF bool

	writeMu   sync.Mutex
	closeOnce sync.Once
}

func (c *wsServerConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readBuf) == 0 {
		if c.peerEOF {
			return 0, io.EOF
		}
		if err := c.readNextFrame(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *wsServerConn) readNextFrame() error {
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		payloadLen := uint64(hdr[1] & 0x7F)

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return err
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return err
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}

		if payloadLen > wsMaxPayloadSize {
			return errors.New("trojan: ws frame payload exceeds limit")
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
				return err
			}
		}

		payload := make([]byte, int(payloadLen))
		if payloadLen > 0 {
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return err
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i%4]
				}
			}
		}

		switch opcode {
		case wsOpPing:
			if len(payload) > wsMaxControlFrame {
				return errors.New("trojan: ws ping payload too large")
			}
			_ = c.writeFrame(wsOpPong, payload)
		case wsOpPong:
			continue
		case wsOpClose:
			c.peerEOF = true
			var codeBuf [2]byte
			binary.BigEndian.PutUint16(codeBuf[:], 1000)
			_ = c.writeFrame(wsOpClose, codeBuf[:])
			return io.EOF
		case wsOpText, wsOpBinary:
			if c.inFrag {
				return errors.New("trojan: ws unexpected data frame while fragmented")
			}
			c.inFrag = !fin
			if len(payload) > 0 {
				c.readBuf = append(c.readBuf, payload...)
				return nil
			}
		case wsOpContinuation:
			if !c.inFrag {
				return errors.New("trojan: ws unexpected continuation frame")
			}
			c.inFrag = !fin
			if len(payload) > 0 {
				c.readBuf = append(c.readBuf, payload...)
				return nil
			}
		default:
			return fmt.Errorf("trojan: ws unsupported opcode 0x%x", opcode)
		}
	}
}

func (c *wsServerConn) Write(p []byte) (int, error) {
	if err := c.writeFrame(wsOpBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsServerConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var hdr [10]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	hdrLen := 2
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	frame := make([]byte, hdrLen+n)
	copy(frame[:hdrLen], hdr[:hdrLen])
	copy(frame[hdrLen:], payload)
	_, err := c.conn.Write(frame)
	return err
}

func (c *wsServerConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		var codeBuf [2]byte
		binary.BigEndian.PutUint16(codeBuf[:], 1000)
		_ = c.writeFrame(wsOpClose, codeBuf[:])
		err = c.conn.Close()
	})
	return err
}

func (c *wsServerConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *wsServerConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *wsServerConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *wsServerConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *wsServerConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

type recordingReader struct {
	r   io.Reader
	buf []byte
}

func (rr *recordingReader) Read(p []byte) (int, error) {
	n, err := rr.r.Read(p)
	if n > 0 {
		rr.buf = append(rr.buf, p[:n]...)
	}
	return n, err
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (bc *bufferedConn) Read(p []byte) (int, error) {
	return bc.br.Read(p)
}

func (bc *bufferedConn) CloseWrite() error {
	if cw, ok := bc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func headerContainsToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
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
