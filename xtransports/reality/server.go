package reality

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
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
	utls "github.com/refraction-networking/utls"
)

const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultUDPIdleTimeout   = 2 * time.Minute
	maxClientHelloRecordLen = 32 * 1024
	maxUDPPacketSize        = 65535
	realityCertTemplateTTL  = 1 * time.Hour
	maxCachedCertTemplates  = 256
)

var dummyX25519Pub = func() *ecdh.PublicKey {
	var base [32]byte
	base[0] = 9
	pub, err := ecdh.X25519().NewPublicKey(base[:])
	if err != nil {
		panic(err)
	}
	return pub
}()

type cachedCertTemplate struct {
	ecPriv    *ecdsa.PrivateKey
	derCert   []byte
	rawSPKI   []byte
	expiresAt time.Time
}

var realityCertCache = struct {
	mu      sync.Mutex
	entries map[string]cachedCertTemplate
}{
	entries: make(map[string]cachedCertTemplate),
}

var _ inbound.ListenerServer = (*Server)(nil)

var serverRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// RegisterInbound registers the VLESS+REALITY inbound server under
// "vless-reality" and "reality".
func RegisterInbound(reg *inbound.Registry) {
	if reg == nil {
		return
	}
	factory := func(spec inbound.Spec) (inbound.ListenerServer, error) {
		return NewServerFromSpec(spec)
	}
	reg.Register("vless-reality", factory)
	reg.Register("reality", factory)
}

// ServerUser defines an authorized VLESS+REALITY client identity.
type ServerUser struct {
	ID   string
	UUID string
	Flow string
	Tags map[string]string
}

// ServerConfig configures a VLESS+REALITY inbound Server.
type ServerConfig struct {
	PrivateKey  string
	ShortIDs    []string
	Dest        string
	ServerNames []string
	MaxTimeDiff time.Duration
	Users       []ServerUser
	UUIDs       []string
	Backend     inbound.Backend
	Guard       *ssrf.Guard
	Now         func() time.Time
}

type parsedUser struct {
	uuid [16]byte
	id   string
	flow string
	tags map[string]string
}

type targetPacketBackend interface {
	DialTargetPacket(ctx context.Context, subj pipeline.Subject, addr string) (net.PacketConn, error)
}

type realityUserTable struct {
	byUUID map[[16]byte]parsedUser
}

// Server implements a VLESS+REALITY inbound listener with active probing
// resistance via transparent TCP splicing to Dest.
type Server struct {
	privKey     *ecdh.PrivateKey
	shortIDs    [][realityShortIDSize]byte
	dest        string
	serverNames map[string]struct{}
	maxTimeDiff time.Duration
	users       atomic.Pointer[realityUserTable]
	backend     inbound.Backend
	guard       *ssrf.Guard
	now         func() time.Time

	mu        sync.Mutex
	listeners map[net.Listener]struct{}
	baseCtx   context.Context
	cancel    context.CancelFunc
	activeWg  sync.WaitGroup
	closed    atomic.Bool
}

// GenerateX25519Keypair generates a base64url-encoded X25519 private/public keypair
// suitable for REALITY server and client configurations.
func GenerateX25519Keypair() (privateKeyB64, publicKeyB64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("reality: generate X25519 keypair: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// NewServerFromSpec constructs a VLESS+REALITY Server from an inbound.Spec.
func NewServerFromSpec(spec inbound.Spec) (*Server, error) {
	if spec.Reality == nil {
		return nil, errors.New("reality: missing reality configuration")
	}

	dest := strings.TrimSpace(spec.Reality.Dest)
	if dest == "" && spec.Fallback != nil {
		dest = strings.TrimSpace(spec.Fallback.Addr)
	}

	var users []ServerUser
	appendUsers := func(list []inbound.UserSpec) {
		for _, u := range list {
			if strings.TrimSpace(u.UUID) == "" &&
				(strings.TrimSpace(u.Username) != "" || strings.TrimSpace(u.Token) != "" || strings.TrimSpace(u.Password) != "") {
				continue
			}
			users = append(users, ServerUser{
				ID:   u.ID,
				UUID: u.UUID,
				Flow: u.Flow,
				Tags: maps.Clone(u.Tags),
			})
		}
	}
	appendUsers(spec.Users)
	if spec.Auth != nil {
		appendUsers(spec.Auth.Users)
	}

	return NewServer(ServerConfig{
		PrivateKey:  spec.Reality.PrivateKey,
		ShortIDs:    spec.Reality.ShortIDs,
		Dest:        dest,
		ServerNames: spec.Reality.ServerNames,
		MaxTimeDiff: spec.Reality.MaxTimeDiff,
		Users:       users,
		UUIDs:       spec.Reality.UUIDs,
		Backend:     spec.Backend,
		Guard:       spec.Guard,
	})
}

// NewServer constructs and validates a VLESS+REALITY inbound Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Backend == nil {
		return nil, inbound.ErrNilBackend
	}
	if cfg.MaxTimeDiff < 0 {
		return nil, fmt.Errorf("reality: max_time_diff must be >= 0, got %s", cfg.MaxTimeDiff)
	}

	privBytes, err := DecodePublicKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("reality: private key: %w", err)
	}
	privKey, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("reality: invalid X25519 private key: %w", err)
	}

	var shortIDs [][realityShortIDSize]byte
	if len(cfg.ShortIDs) == 0 {
		shortIDs = [][realityShortIDSize]byte{{}}
	} else {
		shortIDs = make([][realityShortIDSize]byte, 0, len(cfg.ShortIDs))
		for _, raw := range cfg.ShortIDs {
			sid, err := ParseShortID(raw)
			if err != nil {
				return nil, fmt.Errorf("reality: %w", err)
			}
			shortIDs = append(shortIDs, sid)
		}
	}

	dest := strings.TrimSpace(cfg.Dest)
	if dest != "" {
		if _, _, err := net.SplitHostPort(dest); err != nil {
			return nil, fmt.Errorf("reality: invalid dest %q: %w", dest, err)
		}
	}

	var serverNames map[string]struct{}
	if len(cfg.ServerNames) > 0 {
		serverNames = make(map[string]struct{}, len(cfg.ServerNames))
		for _, sn := range cfg.ServerNames {
			norm := strings.ToLower(strings.TrimSpace(sn))
			if norm != "" {
				serverNames[norm] = struct{}{}
			}
		}
	}

	tbl, err := buildRealityUserTable(cfg.Users, cfg.UUIDs)
	if err != nil {
		return nil, err
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	srv := &Server{
		privKey:     privKey,
		shortIDs:    shortIDs,
		dest:        dest,
		serverNames: serverNames,
		maxTimeDiff: cfg.MaxTimeDiff,
		backend:     cfg.Backend,
		guard:       cfg.Guard,
		now:         nowFn,
	}
	srv.users.Store(tbl)
	return srv, nil
}

func buildRealityUserTable(rawUsers []ServerUser, uuids []string) (*realityUserTable, error) {
	byUUID := make(map[[16]byte]parsedUser, len(rawUsers)+len(uuids))
	for _, u := range rawUsers {
		uid, err := ParseUUID(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("reality: user %q: %w", u.ID, err)
		}
		if _, dup := byUUID[uid]; dup {
			continue
		}
		id := strings.TrimSpace(u.ID)
		if id == "" {
			id = formatUUID(uid)
		}
		byUUID[uid] = parsedUser{
			uuid: uid,
			id:   id,
			flow: strings.TrimSpace(u.Flow),
			tags: maps.Clone(u.Tags),
		}
	}
	for _, raw := range uuids {
		uid, err := ParseUUID(raw)
		if err != nil {
			return nil, fmt.Errorf("reality: %w", err)
		}
		if _, dup := byUUID[uid]; dup {
			continue
		}
		byUUID[uid] = parsedUser{
			uuid: uid,
			id:   formatUUID(uid),
		}
	}
	return &realityUserTable{byUUID: byUUID}, nil
}

// UpdateUsers atomically replaces the active VLESS+REALITY UUID table on s.
func (s *Server) UpdateUsers(cfg inbound.UserUpdateConfig) error {
	if s == nil {
		return nil
	}
	raw := make([]ServerUser, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		raw = append(raw, ServerUser{
			ID:   u.ID,
			UUID: u.UUID,
			Flow: u.Flow,
		})
	}
	tbl, err := buildRealityUserTable(raw, cfg.UUIDs)
	if err != nil {
		return err
	}
	s.users.Store(tbl)
	return nil
}

// Serve accepts connections on ln until ln is closed or Shutdown is called.
func (s *Server) Serve(ln net.Listener) error {
	if ln == nil {
		return errors.New("reality: nil listener")
	}
	if s.closed.Load() {
		return net.ErrClosed
	}

	baseCtx := s.ensureContext()

	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return net.ErrClosed
	}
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

// Shutdown closes active listeners, cancels active connections, and waits for
// connection goroutines to exit until ctx expires.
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

func (s *Server) ensureContext() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.baseCtx == nil {
		s.baseCtx, s.cancel = context.WithCancel(context.Background())
	}
	return s.baseCtx
}

func (s *Server) handleConn(ctx context.Context, rawConn net.Conn) {
	defer rawConn.Close()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})
	defer stopCancel()

	_ = rawConn.SetReadDeadline(time.Now().Add(defaultHandshakeTimeout))

	var recHdr [5]byte
	n, err := io.ReadFull(rawConn, recHdr[:])
	rawHello := make([]byte, n)
	copy(rawHello, recHdr[:n])
	if err != nil {
		if n > 0 {
			s.spliceToDest(ctx, rawConn, rawHello)
		}
		return
	}

	if recHdr[0] != 0x16 {
		s.spliceToDest(ctx, rawConn, rawHello)
		return
	}

	recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
	if recLen == 0 || recLen > maxClientHelloRecordLen {
		s.spliceToDest(ctx, rawConn, rawHello)
		return
	}

	hsMsg := make([]byte, recLen)
	n, err = io.ReadFull(rawConn, hsMsg)
	rawHello = append(rawHello, hsMsg[:n]...)
	if err != nil {
		s.spliceToDest(ctx, rawConn, rawHello)
		return
	}

	authKey, serverName, ok := s.authenticateClientHello(hsMsg)
	if !ok {
		s.spliceToDest(ctx, rawConn, rawHello)
		return
	}

	cert, err := buildREALITYCert(authKey, serverName)
	if err != nil {
		return
	}

	_ = rawConn.SetReadDeadline(time.Time{})

	rc := &prefixReplayConn{
		Conn: rawConn,
		r:    io.MultiReader(bytes.NewReader(rawHello), rawConn),
	}
	tlsSrv := tls.Server(rc, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	defer tlsSrv.Close()

	hsCtx, hsCancel := context.WithTimeout(ctx, defaultHandshakeTimeout)
	err = tlsSrv.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		return
	}

	s.handleVLESSStream(ctx, tlsSrv)
}

func (s *Server) authenticateClientHello(hsMsg []byte) ([]byte, string, bool) {
	ch := utls.UnmarshalClientHello(hsMsg)
	if ch == nil {
		_, _ = s.privKey.ECDH(dummyX25519Pub)
		return nil, "", false
	}

	// Perform ECDH before checking ServerName / SessionId to eliminate
	// early-return timing oracles on SNI matching.
	clientX25519 := extractClientX25519KeyShare(ch.KeyShares)
	var clientPub *ecdh.PublicKey
	validKeyShare := false
	if clientX25519 != nil {
		if pub, err := ecdh.X25519().NewPublicKey(clientX25519); err == nil {
			clientPub = pub
			validKeyShare = true
		}
	}
	if !validKeyShare {
		clientPub = dummyX25519Pub
	}

	sharedSecret, err := s.privKey.ECDH(clientPub)
	if err != nil || !validKeyShare {
		return nil, "", false
	}
	if !s.matchServerName(ch.ServerName) {
		return nil, "", false
	}
	if len(ch.SessionId) != 32 || len(ch.Random) < 32 {
		return nil, "", false
	}
	authKey, err := DeriveAuthKey(sharedSecret, ch.Random[:20])
	if err != nil {
		return nil, "", false
	}

	// Reconstruct AAD by zeroing the 32-byte SessionId inside hsMsg.
	// Handshake header (4) + legacy_version (2) + random (32) + session_id_len (1) = 39.
	if len(hsMsg) < 39+32 || hsMsg[38] != 32 {
		return nil, "", false
	}
	aad := make([]byte, len(hsMsg))
	copy(aad, hsMsg)
	for i := 39; i < 39+32; i++ {
		aad[i] = 0
	}

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, "", false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", false
	}
	plain, err := gcm.Open(nil, ch.Random[20:32], ch.SessionId, aad)
	if err != nil || len(plain) < 16 {
		return nil, "", false
	}

	if s.maxTimeDiff > 0 {
		clientTS := int64(binary.BigEndian.Uint32(plain[4:8]))
		diff := s.now().Unix() - clientTS
		if diff < 0 {
			diff = -diff
		}
		if diff > int64(s.maxTimeDiff.Seconds()) {
			return nil, "", false
		}
	}

	if !s.matchShortID(plain[8:16]) {
		return nil, "", false
	}

	return authKey, ch.ServerName, true
}

func (s *Server) matchServerName(sni string) bool {
	if len(s.serverNames) == 0 {
		return true
	}
	_, ok := s.serverNames[strings.ToLower(strings.TrimSpace(sni))]
	return ok
}

func (s *Server) matchShortID(got []byte) bool {
	if len(got) != realityShortIDSize {
		return false
	}
	matched := 0
	for i := range s.shortIDs {
		if subtle.ConstantTimeCompare(got, s.shortIDs[i][:]) == 1 {
			matched = 1
		}
	}
	return matched == 1
}

func extractClientX25519KeyShare(shares []utls.KeyShare) []byte {
	for _, ks := range shares {
		if ks.Group == utls.X25519 && len(ks.Data) == 32 {
			return ks.Data
		}
	}
	for _, ks := range shares {
		if ks.Group == utls.X25519MLKEM768 && len(ks.Data) == 1216 {
			return ks.Data[1184:]
		}
	}
	return nil
}

func getOrCreateREALITYCertTemplate(serverName string) (cachedCertTemplate, error) {
	now := time.Now()
	realityCertCache.mu.Lock()
	if entry, ok := realityCertCache.entries[serverName]; ok && now.Before(entry.expiresAt) {
		realityCertCache.mu.Unlock()
		return entry, nil
	}
	realityCertCache.mu.Unlock()

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return cachedCertTemplate{}, err
	}

	var dnsNames []string
	if serverName != "" {
		dnsNames = []string{serverName}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: serverName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}

	derCert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecPriv.PublicKey, ecPriv)
	if err != nil {
		return cachedCertTemplate{}, err
	}
	parsedCert, err := x509.ParseCertificate(derCert)
	if err != nil {
		return cachedCertTemplate{}, err
	}

	entry := cachedCertTemplate{
		ecPriv:    ecPriv,
		derCert:   derCert,
		rawSPKI:   parsedCert.RawSubjectPublicKeyInfo,
		expiresAt: now.Add(realityCertTemplateTTL),
	}

	realityCertCache.mu.Lock()
	if len(realityCertCache.entries) >= maxCachedCertTemplates {
		for k, v := range realityCertCache.entries {
			if now.After(v.expiresAt) || len(realityCertCache.entries) >= maxCachedCertTemplates {
				delete(realityCertCache.entries, k)
			}
		}
	}
	realityCertCache.entries[serverName] = entry
	realityCertCache.mu.Unlock()
	return entry, nil
}

func buildREALITYCert(authKey []byte, serverName string) (tls.Certificate, error) {
	tmpl, err := getOrCreateREALITYCertTemplate(serverName)
	if err != nil {
		return tls.Certificate{}, err
	}

	mac := hmac.New(sha512.New, authKey)
	mac.Write(tmpl.rawSPKI)
	hmacSig := mac.Sum(nil)

	var signedCert struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	if _, err := asn1.Unmarshal(tmpl.derCert, &signedCert); err != nil {
		return tls.Certificate{}, err
	}
	signedCert.SignatureValue = asn1.BitString{
		Bytes:     hmacSig,
		BitLength: len(hmacSig) * 8,
	}
	patchedDER, err := asn1.Marshal(signedCert)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{patchedDER},
		PrivateKey:  tmpl.ecPriv,
	}, nil
}

func (s *Server) spliceToDest(ctx context.Context, rawConn net.Conn, rawHello []byte) {
	if s.dest == "" {
		return
	}
	_ = rawConn.SetReadDeadline(time.Time{})

	dialCtx, cancel := context.WithTimeout(ctx, defaultHandshakeTimeout)
	destConn, err := (&net.Dialer{Timeout: defaultHandshakeTimeout}).DialContext(dialCtx, "tcp", s.dest)
	cancel()
	if err != nil {
		return
	}
	defer destConn.Close()

	if len(rawHello) > 0 {
		if _, err := destConn.Write(rawHello); err != nil {
			return
		}
	}

	_ = relayConn(ctx, rawConn, destConn)
}

func (s *Server) handleVLESSStream(ctx context.Context, tlsSrv *tls.Conn) {
	_ = tlsSrv.SetReadDeadline(time.Now().Add(defaultHandshakeTimeout))
	req, err := readVLESSRequest(tlsSrv)
	_ = tlsSrv.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	user, ok := s.authenticateUUID(req.uuid)
	if !ok {
		return
	}

	subj := pipeline.Subject{
		ID:         user.id,
		AuthMethod: "vless-reality",
		Tags:       maps.Clone(user.tags),
	}

	switch req.cmd {
	case vlessCmdTCP:
		s.handleVLESSTCP(ctx, tlsSrv, subj, req.host, req.port)
	case vlessCmdUDP:
		s.handleVLESSUDP(ctx, tlsSrv, subj, req.host, req.port)
	}
}

type vlessRequest struct {
	uuid [16]byte
	cmd  byte
	host string
	port uint16
}

func readVLESSRequest(r io.Reader) (vlessRequest, error) {
	var req vlessRequest

	var head [18]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return req, err
	}
	if head[0] != vlessVersion {
		return req, fmt.Errorf("reality: unsupported VLESS version %d", head[0])
	}
	copy(req.uuid[:], head[1:17])

	addonLen := int(head[17])
	if addonLen > 0 {
		addons := make([]byte, addonLen)
		if _, err := io.ReadFull(r, addons); err != nil {
			return req, err
		}
	}

	var cmdPort [3]byte
	if _, err := io.ReadFull(r, cmdPort[:]); err != nil {
		return req, err
	}
	req.cmd = cmdPort[0]
	if req.cmd != vlessCmdTCP && req.cmd != vlessCmdUDP {
		return req, fmt.Errorf("reality: unsupported VLESS command 0x%02x", req.cmd)
	}
	req.port = binary.BigEndian.Uint16(cmdPort[1:3])

	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return req, err
	}

	switch atyp[0] {
	case vlessAddrIPv4:
		var buf [4]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return req, err
		}
		req.host = net.IP(buf[:]).String()
	case vlessAddrIPv6:
		var buf [16]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return req, err
		}
		req.host = net.IP(buf[:]).String()
	case vlessAddrDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(r, dlen[:]); err != nil {
			return req, err
		}
		if dlen[0] == 0 {
			return req, errors.New("reality: empty VLESS domain")
		}
		domain := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return req, err
		}
		req.host = string(domain)
	default:
		return req, fmt.Errorf("reality: unsupported VLESS address type 0x%02x", atyp[0])
	}

	return req, nil
}

func (s *Server) authenticateUUID(raw [16]byte) (parsedUser, bool) {
	tbl := s.users.Load()
	if tbl == nil {
		return parsedUser{}, false
	}
	u, ok := tbl.byUUID[raw]
	return u, ok
}

func (s *Server) checkGuardHostPort(host string, port uint16) error {
	if s.guard == nil {
		return nil
	}
	if s.guard.HasDeniedPort(port) {
		return fmt.Errorf("%w: port %d blocked by policy", ssrf.ErrBlocked, port)
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return s.guard.CheckAddrPort(netip.AddrPortFrom(addr.Unmap(), port))
	}
	return nil
}

func (s *Server) handleVLESSTCP(ctx context.Context, tlsSrv *tls.Conn, subj pipeline.Subject, host string, port uint16) {
	if err := s.checkGuardHostPort(host, port); err != nil {
		return
	}
	if tlsSrv != nil && tlsSrv.RemoteAddr() != nil {
		ctx = pipeline.WithClientAddr(ctx, tlsSrv.RemoteAddr().String())
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	targetConn, err := s.backend.DialTarget(ctx, subj, "tcp", targetAddr)
	if err != nil {
		return
	}
	defer targetConn.Close()

	if _, err := tlsSrv.Write([]byte{vlessVersion, 0x00}); err != nil {
		return
	}

	_ = relayConn(ctx, tlsSrv, targetConn)
}

func (s *Server) handleVLESSUDP(ctx context.Context, tlsSrv *tls.Conn, subj pipeline.Subject, host string, port uint16) {
	if err := s.checkGuardHostPort(host, port); err != nil {
		return
	}
	if tlsSrv != nil && tlsSrv.RemoteAddr() != nil {
		ctx = pipeline.WithClientAddr(ctx, tlsSrv.RemoteAddr().String())
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	tb, hasTargetPacket := s.backend.(targetPacketBackend)

	resolvedUDPAddr, err := s.resolveUDPTarget(ctx, host, port, hasTargetPacket && s.guard == nil)
	if err != nil {
		return
	}

	var pc net.PacketConn
	if hasTargetPacket {
		pc, err = tb.DialTargetPacket(ctx, subj, targetAddr)
	} else {
		pc, err = s.backend.DialPacket(ctx, subj)
	}
	if err != nil {
		return
	}
	defer pc.Close()

	if _, err := tlsSrv.Write([]byte{vlessVersion, 0x00}); err != nil {
		return
	}

	relayVLESSUDP(ctx, tlsSrv, pc, resolvedUDPAddr)
}

func (s *Server) resolveUDPTarget(ctx context.Context, host string, port uint16, allowUnresolved bool) (net.Addr, error) {
	cleanHost := strings.Trim(host, "[]")
	if addr, err := netip.ParseAddr(cleanHost); err == nil {
		unmapped := addr.Unmap()
		if s.guard != nil {
			if err := s.guard.CheckAddrPort(netip.AddrPortFrom(unmapped, port)); err != nil {
				return nil, err
			}
		}
		return &net.UDPAddr{IP: net.IP(unmapped.AsSlice()), Port: int(port)}, nil
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
	if err != nil || len(ips) == 0 {
		if allowUnresolved {
			return udpTargetAddr(net.JoinHostPort(host, strconv.Itoa(int(port)))), nil
		}
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("reality: no addresses resolved for %q", host)
	}

	if s.guard == nil {
		return &net.UDPAddr{IP: ips[0].IP, Zone: ips[0].Zone, Port: int(port)}, nil
	}

	var firstErr error
	for _, ipAddr := range ips {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		if err := s.guard.CheckAddrPort(netip.AddrPortFrom(addr.Unmap(), port)); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return &net.UDPAddr{IP: ipAddr.IP, Zone: ipAddr.Zone, Port: int(port)}, nil
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, fmt.Errorf("%w: no permitted addresses for %q", ssrf.ErrBlocked, host)
}

func relayVLESSUDP(ctx context.Context, tlsSrv *tls.Conn, pc net.PacketConn, targetAddr net.Addr) {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = tlsSrv.Close()
		_ = pc.Close()
	})
	defer stopCancel()

	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Target
	go func() {
		defer wg.Done()
		defer func() {
			_ = pc.Close()
			_ = tlsSrv.Close()
		}()
		var lenBuf [2]byte
		buf := make([]byte, maxUDPPacketSize)
		for {
			_ = tlsSrv.SetReadDeadline(time.Now().Add(defaultUDPIdleTimeout))
			if _, err := io.ReadFull(tlsSrv, lenBuf[:]); err != nil {
				return
			}
			pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if pktLen > 0 {
				if _, err := io.ReadFull(tlsSrv, buf[:pktLen]); err != nil {
					return
				}
			}
			if _, err := pc.WriteTo(buf[:pktLen], targetAddr); err != nil {
				return
			}
		}
	}()

	// Target -> Client
	go func() {
		defer wg.Done()
		defer func() {
			_ = tlsSrv.Close()
			_ = pc.Close()
		}()
		frame := make([]byte, 2+maxUDPPacketSize)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(defaultUDPIdleTimeout))
			n, _, err := pc.ReadFrom(frame[2:])
			if err != nil {
				return
			}
			if n > maxUDPPacketSize {
				continue
			}
			binary.BigEndian.PutUint16(frame[:2], uint16(n))
			if _, err := tlsSrv.Write(frame[:2+n]); err != nil {
				return
			}
		}
	}()

	wg.Wait()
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
		closeWrite(b)
		done <- err
	}()

	bufPtr := serverRelayBufPool.Get().(*[]byte)
	_, errB := io.CopyBuffer(a, b, *bufPtr)
	serverRelayBufPool.Put(bufPtr)
	closeWrite(a)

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

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func formatUUID(u [16]byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

type prefixReplayConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixReplayConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *prefixReplayConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type udpTargetAddr string

func (a udpTargetAddr) Network() string { return "udp" }
func (a udpTargetAddr) String() string  { return string(a) }
