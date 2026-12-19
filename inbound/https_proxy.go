package inbound

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/router"
	"github.com/baibeicha/trectacore/ssrf"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const defaultFallbackHTML = "<!doctype html><html><head><title>Welcome</title></head><body><h1>Welcome</h1></body></html>"

// HTTPSProxyConfig configures an HTTPS / HTTP2 CONNECT proxy with anti-probing
// masquerade fallback.
type HTTPSProxyConfig struct {
	Backend   Backend
	Auth      *AuthSpec
	Users     []UserSpec
	TLS       *TLSSpec
	ACME      *ACMESpec
	Fallback  *FallbackSpec
	Transport *TransportSpec
	Tunnels   *TunnelRegistry
	ErrorLog  *log.Logger
}

// HTTPSProxy is a TLS-terminating HTTP/1.1 and HTTP/2 forward/CONNECT proxy
// that disguises unauthenticated probes behind a configurable masquerade fallback.
type HTTPSProxy struct {
	sharedTunnels bool
	backend       Backend
	auth          *Authenticator
	tlsConfig     *tls.Config
	acmeMgr       *autocert.Manager
	acmeCfg       *ACMESpec
	transport     *TransportSpec
	fallback      http.Handler
	fbTransp      *http.Transport
	tunnels       *TunnelRegistry
	errorLog      *log.Logger

	mu         sync.Mutex
	httpServer *http.Server
	acmeServer *http.Server
	listeners  map[net.Listener]struct{}
	baseCtx    context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	closed     atomic.Bool
}

// NewHTTPSProxyFromSpec constructs an HTTPSProxy from a generic inbound Spec.
func NewHTTPSProxyFromSpec(spec Spec) (*HTTPSProxy, error) {
	return NewHTTPSProxy(HTTPSProxyConfig{
		Backend:   spec.Backend,
		Auth:      spec.Auth,
		Users:     spec.Users,
		TLS:       spec.TLS,
		ACME:      spec.ACME,
		Fallback:  spec.Fallback,
		Transport: spec.Transport,
		Tunnels:   spec.Tunnels,
	})
}

// NewHTTPSProxy validates cfg and constructs a ready-to-serve HTTPSProxy.
func NewHTTPSProxy(cfg HTTPSProxyConfig) (*HTTPSProxy, error) {
	if cfg.Backend == nil {
		return nil, ErrNilBackend
	}

	auth, err := NewAuthenticator(cfg.Auth, cfg.Users)
	if err != nil {
		return nil, err
	}

	tlsConfig, acmeMgr, acmeCfg, err := buildHTTPSTLSConfig(cfg.TLS, cfg.ACME)
	if err != nil {
		return nil, err
	}

	fallbackHandler, fbTransport, err := buildMasqueradeFallback(cfg.Fallback)
	if err != nil {
		return nil, err
	}

	var transportCopy *TransportSpec
	if cfg.Transport != nil {
		cp := *cfg.Transport
		if cfg.Transport.Headers != nil {
			cp.Headers = make(map[string]string, len(cfg.Transport.Headers))
			for k, v := range cfg.Transport.Headers {
				cp.Headers[k] = v
			}
		}
		transportCopy = &cp
	}

	tunnels := cfg.Tunnels
	if tunnels == nil {
		tunnels = NewTunnelRegistry()
	}

	p := &HTTPSProxy{sharedTunnels: cfg.Tunnels != nil,
		backend:   cfg.Backend,
		auth:      auth,
		tlsConfig: tlsConfig,
		acmeMgr:   acmeMgr,
		acmeCfg:   acmeCfg,
		transport: transportCopy,
		fallback:  fallbackHandler,
		fbTransp:  fbTransport,
		tunnels:   tunnels,
		errorLog:  cfg.ErrorLog,
	}

	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetHTTP2(true)

	p.baseCtx, p.cancel = context.WithCancel(context.Background())
	p.httpServer = &http.Server{
		Handler:             p,
		TLSConfig:           tlsConfig.Clone(),
		Protocols:           &protos,
		ReadHeaderTimeout:   5 * time.Second,
		IdleTimeout:         60 * time.Second,
		MaxHeaderBytes:      32 << 10,
		MaxHeaderValueCount: 128,
		ErrorLog:            cfg.ErrorLog,
		BaseContext:         func(net.Listener) context.Context { return p.baseCtx },
	}

	return p, nil
}

// UpdateUsers atomically replaces the active user and token credentials on p.
func (p *HTTPSProxy) UpdateUsers(cfg UserUpdateConfig) error {
	if p == nil || p.auth == nil {
		return nil
	}
	p.auth.Update(userSpecsFromUpdateConfig(cfg), cfg.Tokens)
	return nil
}

// TLSConfig returns a clone of the server TLS configuration.
func (p *HTTPSProxy) TLSConfig() *tls.Config {
	if p == nil || p.tlsConfig == nil {
		return nil
	}
	return p.tlsConfig.Clone()
}

// HTTPChallengeHandler returns an HTTP-01 challenge handler wrapping fallback
// when ACME is enabled, or fallback directly otherwise.
func (p *HTTPSProxy) HTTPChallengeHandler(fallback http.Handler) http.Handler {
	if p != nil && p.acmeMgr != nil {
		return p.acmeMgr.HTTPHandler(fallback)
	}
	if fallback != nil {
		return fallback
	}
	return http.NotFoundHandler()
}

// Serve accepts TLS connections on ln and serves HTTP/1.1 and HTTP/2 proxy or
// masquerade fallback traffic until Shutdown is called or ln is closed.
func (p *HTTPSProxy) Serve(ln net.Listener) error {
	if p == nil || p.backend == nil {
		return ErrNilBackend
	}
	if ln == nil {
		return errors.New("inbound: nil listener")
	}
	if p.closed.Load() {
		return net.ErrClosed
	}

	if err := p.maybeStartACMEHTTPServer(); err != nil {
		return err
	}

	tlsLn := tls.NewListener(ln, p.tlsConfig.Clone())

	p.mu.Lock()
	if p.listeners == nil {
		p.listeners = make(map[net.Listener]struct{})
	}
	p.listeners[tlsLn] = struct{}{}
	srv := p.httpServer
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		delete(p.listeners, tlsLn)
		p.mu.Unlock()
	}()

	err := srv.Serve(tlsLn)
	if p.closed.Load() || errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (p *HTTPSProxy) maybeStartACMEHTTPServer() error {
	if p.acmeMgr == nil || p.acmeCfg == nil {
		return nil
	}
	httpAddr := strings.TrimSpace(p.acmeCfg.HTTPAddr)
	if httpAddr == "" {
		return nil
	}
	challenge := strings.ToLower(strings.TrimSpace(p.acmeCfg.Challenge))
	if challenge != "" && challenge != "http-01" {
		return nil
	}

	p.mu.Lock()
	if p.acmeServer != nil {
		p.mu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", httpAddr)
	if err != nil {
		p.mu.Unlock()
		return fmt.Errorf("inbound: acme http-01 listen %s: %w", httpAddr, err)
	}
	acmeSrv := &http.Server{
		Handler:             p.acmeMgr.HTTPHandler(nil),
		ReadHeaderTimeout:   5 * time.Second,
		IdleTimeout:         60 * time.Second,
		MaxHeaderBytes:      32 << 10,
		MaxHeaderValueCount: 128,
		ErrorLog:            p.errorLog,
	}
	p.acmeServer = acmeSrv
	p.mu.Unlock()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		_ = acmeSrv.Serve(ln)
	}()
	return nil
}

// Shutdown gracefully stops the proxy server, any ACME HTTP-01 listener, and
// active handlers until ctx expires.
func (p *HTTPSProxy) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	p.closed.Store(true)

	p.mu.Lock()
	srv := p.httpServer
	acmeSrv := p.acmeServer
	listeners := make([]net.Listener, 0, len(p.listeners))
	for ln := range p.listeners {
		listeners = append(listeners, ln)
	}
	p.mu.Unlock()

	drainCtx := ctx
	var cancelDrain context.CancelFunc
	if drainCtx == nil || drainCtx.Done() == nil {
		drainCtx, cancelDrain = context.WithTimeout(context.Background(), 0)
		defer cancelDrain()
	}

	drainErrCh := make(chan error, 1)
	if !p.sharedTunnels && p.tunnels != nil {
		go func() {
			drainErrCh <- p.tunnels.Drain(drainCtx)
		}()
	} else {
		drainErrCh <- nil
	}

	var firstErr error
	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil {
			firstErr = err
			_ = srv.Close()
		}
	} else {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}
	if drainErr := <-drainErrCh; drainErr != nil && firstErr == nil {
		firstErr = drainErr
	}
	if acmeSrv != nil {
		if err := acmeSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if p.fbTransp != nil {
		p.fbTransp.CloseIdleConnections()
	}
	if p.cancel != nil {
		p.cancel()
	}

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return firstErr
	case <-ctx.Done():
		if firstErr == nil {
			return ctx.Err()
		}
		return firstErr
	}
}

// ServeHTTP authenticates incoming requests, serving masquerade fallback on
// unauthenticated probes and dispatching authenticated HTTP/1.1 or HTTP/2 proxy
// requests to the backend.
func (p *HTTPSProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	subj, ok := p.authenticateRequest(r)
	if !ok {
		p.serveMasquerade(w, r)
		return
	}

	if hasSubjectData(subj) {
		r = r.WithContext(WithSubject(r.Context(), subj))
	}

	if r.ProtoMajor == 2 && r.Method == http.MethodConnect {
		p.handleHTTP2Connect(w, r, subj)
		return
	}

	p.backend.ServeHTTP(w, r)
}

func (p *HTTPSProxy) authenticateRequest(r *http.Request) (pipeline.Subject, bool) {
	if r == nil {
		return pipeline.Subject{}, false
	}

	// a) Proxy-Authorization (Basic or Bearer) via Authenticator.
	if strings.TrimSpace(r.Header.Get("Proxy-Authorization")) != "" {
		if p.auth != nil && (p.auth.hasCredentials() || p.auth.Required()) {
			if subj, ok, err := p.auth.authenticateHTTP(r, true); ok && err == nil {
				return subj, true
			}
		} else if p.allowsAnonymous() && p.auth != nil {
			if subj, ok, err := p.auth.authenticateHTTP(r, false); ok && err == nil {
				return subj, true
			}
		}
	}

	// b) Verified mTLS client certificate.
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
		for _, chain := range r.TLS.VerifiedChains {
			for _, c := range chain {
				if err := validateClientCertNoExternalAIA(c); err != nil {
					return pipeline.Subject{}, false
				}
			}
		}
		cert := r.TLS.PeerCertificates[0]
		if err := validateClientCertNoExternalAIA(cert); err != nil {
			return pipeline.Subject{}, false
		}
		return subjectFromClientCert(cert), true
	}

	// c) Optional secret Transport path / headers.
	if p.hasTransportSecret() && p.matchTransportSecret(r) {
		return pipeline.Subject{
			ID:         "transport",
			AuthMethod: "transport",
		}, true
	}

	// Explicit anonymous mode allows proxy requests (CONNECT / absolute-URI)
	// while still masquerading plain origin-form probes (e.g. GET /).
	if p.allowsAnonymous() && (r.Method == http.MethodConnect || r.URL.IsAbs()) {
		return pipeline.Subject{
			ID:         "anonymous",
			AuthMethod: "anonymous",
		}, true
	}

	return pipeline.Subject{}, false
}

func (p *HTTPSProxy) allowsAnonymous() bool {
	if p.hasClientCA() || p.hasTransportSecret() {
		return false
	}
	if p.auth == nil {
		return false
	}
	return p.auth.allowAnonymous || p.auth.mode == "none"
}

func (p *HTTPSProxy) hasClientCA() bool {
	return p.tlsConfig != nil && (p.tlsConfig.ClientCAs != nil || p.tlsConfig.ClientAuth == tls.RequireAndVerifyClientCert)
}

func (p *HTTPSProxy) hasTransportSecret() bool {
	if p.transport == nil {
		return false
	}
	return strings.TrimSpace(p.transport.Path) != "" || len(p.transport.Headers) > 0
}

func (p *HTTPSProxy) matchTransportSecret(r *http.Request) bool {
	if p.transport == nil {
		return false
	}
	if path := strings.TrimSpace(p.transport.Path); path != "" {
		if r.URL == nil || r.URL.Path != path {
			return false
		}
	}
	for k, expected := range p.transport.Headers {
		if !constantTimeEqual(r.Header.Get(k), expected) {
			return false
		}
	}
	return true
}

func (p *HTTPSProxy) serveMasquerade(w http.ResponseWriter, r *http.Request) {
	// Ensure proxy existence is never leaked in masquerade responses.
	w.Header().Del("Proxy-Authenticate")
	if r.Method == http.MethodConnect && r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	p.fallback.ServeHTTP(w, r)
	if r.Body != nil {
		_ = r.Body.Close()
	}
}

func (p *HTTPSProxy) handleHTTP2Connect(w http.ResponseWriter, r *http.Request, subj pipeline.Subject) {
	target := strings.TrimSpace(r.Host)
	if target == "" && r.URL != nil {
		target = strings.TrimSpace(r.URL.Host)
	}
	if target == "" {
		http.Error(w, "missing CONNECT target host", http.StatusBadRequest)
		return
	}
	target = ensureTargetPort(target, "443")

	dialCtx := pipeline.WithClientAddr(r.Context(), r.RemoteAddr)
	targetConn, err := p.backend.DialTarget(dialCtx, subj, "tcp", target)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, ssrf.ErrBlocked) || errors.Is(err, router.ErrPolicyDenied) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer targetConn.Close()

	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	flush := func() {
		if err := rc.Flush(); err != nil {
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
		}
	}
	flush()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	host, _, _ := net.SplitHostPort(target)
	unregister := p.tunnels.Register(subj.ID, host, func(string) {
		cancel()
		_ = targetConn.Close()
		if r.Body != nil {
			_ = r.Body.Close()
		}
	})
	defer unregister()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = targetConn.Close()
		if r.Body != nil {
			_ = r.Body.Close()
		}
	})
	defer stopCancel()

	copyReqDone := make(chan struct{})
	go func() {
		defer close(copyReqDone)
		if r.Body == nil {
			closeWrite(targetConn)
			return
		}
		bufPtr := relayBufPool.Get().(*[]byte)
		_, _ = io.CopyBuffer(targetConn, r.Body, *bufPtr)
		relayBufPool.Put(bufPtr)
		closeWrite(targetConn)
	}()

	bufPtr := relayBufPool.Get().(*[]byte)
	buf := *bufPtr
	for {
		n, readErr := targetConn.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				break
			}
			flush()
		}
		if readErr != nil {
			break
		}
	}
	relayBufPool.Put(bufPtr)

	_ = targetConn.Close()
	if r.Body != nil {
		_ = r.Body.Close()
	}
	<-copyReqDone
}

func ensureTargetPort(target, defaultPort string) string {
	if _, _, err := net.SplitHostPort(target); err == nil {
		return target
	}
	host := strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
	return net.JoinHostPort(host, defaultPort)
}

func buildHTTPSTLSConfig(tlsSpec *TLSSpec, acmeSpec *ACMESpec) (*tls.Config, *autocert.Manager, *ACMESpec, error) {
	var effectiveACME *ACMESpec
	if acmeSpec != nil && acmeSpec.Enabled {
		effectiveACME = acmeSpec
	} else if tlsSpec != nil && tlsSpec.ACME != nil && tlsSpec.ACME.Enabled {
		effectiveACME = tlsSpec.ACME
	}

	var (
		staticCert    tls.Certificate
		hasStaticCert bool
	)
	if tlsSpec != nil {
		certPEM := strings.TrimSpace(tlsSpec.CertPEM)
		keyPEM := strings.TrimSpace(tlsSpec.KeyPEM)
		certPath := strings.TrimSpace(tlsSpec.CertPath)
		keyPath := strings.TrimSpace(tlsSpec.KeyPath)

		if (certPEM != "") != (keyPEM != "") {
			return nil, nil, nil, errors.New("inbound: tls.cert_pem and tls.key_pem must both be set")
		}
		if (certPath != "") != (keyPath != "") {
			return nil, nil, nil, errors.New("inbound: tls.cert_path and tls.key_path must both be set")
		}

		if certPEM != "" && keyPEM != "" {
			cert, err := tls.X509KeyPair([]byte(tlsSpec.CertPEM), []byte(tlsSpec.KeyPEM))
			if err != nil {
				return nil, nil, nil, fmt.Errorf("inbound: load tls pem certificate: %w", err)
			}
			staticCert = cert
			hasStaticCert = true
		} else if certPath != "" && keyPath != "" {
			cert, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("inbound: load tls certificate files: %w", err)
			}
			staticCert = cert
			hasStaticCert = true
		}
	}

	if !hasStaticCert && effectiveACME == nil {
		return nil, nil, nil, errors.New("inbound: https-proxy requires TLS certificate or ACME configuration")
	}

	minVersion := uint16(tls.VersionTLS12)
	if tlsSpec != nil && strings.TrimSpace(tlsSpec.MinVersion) != "" {
		switch strings.ToLower(strings.TrimSpace(tlsSpec.MinVersion)) {
		case "1.2", "tls1.2", "tlsv1.2":
			minVersion = tls.VersionTLS12
		case "1.3", "tls1.3", "tlsv1.3":
			minVersion = tls.VersionTLS13
		default:
			return nil, nil, nil, fmt.Errorf("inbound: unsupported tls min_version %q", tlsSpec.MinVersion)
		}
	}

	nextProtos := []string{"h2", "http/1.1"}
	if tlsSpec != nil && len(tlsSpec.ALPN) > 0 {
		nextProtos = slices.Clone(tlsSpec.ALPN)
	}

	tlsCfg := &tls.Config{
		MinVersion: minVersion,
		NextProtos: nextProtos,
	}

	var acmeMgr *autocert.Manager
	if effectiveACME != nil {
		domains := make([]string, 0, len(effectiveACME.Domains))
		for _, d := range effectiveACME.Domains {
			if trimmed := strings.TrimSpace(d); trimmed != "" {
				domains = append(domains, trimmed)
			}
		}
		if len(domains) == 0 && tlsSpec != nil && strings.TrimSpace(tlsSpec.ServerName) != "" {
			domains = append(domains, strings.TrimSpace(tlsSpec.ServerName))
		}

		acmeMgr = &autocert.Manager{
			Prompt: autocert.AcceptTOS,
			Email:  strings.TrimSpace(effectiveACME.Email),
		}
		if len(domains) > 0 {
			acmeMgr.HostPolicy = autocert.HostWhitelist(domains...)
		}
		if cacheDir := strings.TrimSpace(effectiveACME.CacheDir); cacheDir != "" {
			acmeMgr.Cache = autocert.DirCache(cacheDir)
		}
		if dirURL := strings.TrimSpace(effectiveACME.DirectoryURL); dirURL != "" {
			acmeMgr.Client = &acme.Client{DirectoryURL: dirURL}
		}

		if !slices.Contains(tlsCfg.NextProtos, acme.ALPNProto) {
			tlsCfg.NextProtos = append(tlsCfg.NextProtos, acme.ALPNProto)
		}

		if hasStaticCert {
			certCopy := staticCert
			tlsCfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if c, err := acmeMgr.GetCertificate(hello); err == nil && c != nil {
					return c, nil
				}
				return &certCopy, nil
			}
			tlsCfg.Certificates = []tls.Certificate{staticCert}
		} else {
			tlsCfg.GetCertificate = acmeMgr.GetCertificate
		}
	} else {
		tlsCfg.Certificates = []tls.Certificate{staticCert}
	}

	if tlsSpec != nil {
		clientCA := strings.TrimSpace(tlsSpec.ClientCA)
		clientCAPEM := strings.TrimSpace(tlsSpec.ClientCAPEM)
		hasClientCA := clientCA != "" || clientCAPEM != ""

		if hasClientCA {
			pool := x509.NewCertPool()
			if clientCAPEM != "" {
				if !pool.AppendCertsFromPEM([]byte(tlsSpec.ClientCAPEM)) {
					return nil, nil, nil, errors.New("inbound: invalid tls.client_ca_pem")
				}
			}
			if clientCA != "" {
				pemBytes, err := os.ReadFile(clientCA)
				if err != nil {
					return nil, nil, nil, fmt.Errorf("inbound: read tls.client_ca %q: %w", clientCA, err)
				}
				if !pool.AppendCertsFromPEM(pemBytes) {
					return nil, nil, nil, fmt.Errorf("inbound: invalid tls.client_ca %q", clientCA)
				}
			}
			tlsCfg.ClientCAs = pool
		}

		if tlsSpec.RequireClientCert {
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		} else if hasClientCA {
			tlsCfg.ClientAuth = tls.VerifyClientCertIfGiven
		}

		// VerCellBreak mitigation: reject client certificates that embed external
		// AIA/OCSP/CRL URLs that could trigger SSRF or side-channel fetches.
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			for _, chain := range verifiedChains {
				for _, cert := range chain {
					if err := validateClientCertNoExternalAIA(cert); err != nil {
						return err
					}
				}
			}
			for _, raw := range rawCerts {
				cert, err := x509.ParseCertificate(raw)
				if err == nil {
					if err := validateClientCertNoExternalAIA(cert); err != nil {
						return err
					}
				}
			}
			return nil
		}
	}

	return tlsCfg, acmeMgr, effectiveACME, nil
}

func validateClientCertNoExternalAIA(cert *x509.Certificate) error {
	if cert == nil {
		return nil
	}
	if len(cert.IssuingCertificateURL) > 0 {
		return fmt.Errorf("inbound: client certificate contains disallowed AIA IssuingCertificateURL (%s)", cert.IssuingCertificateURL[0])
	}
	if len(cert.OCSPServer) > 0 {
		return fmt.Errorf("inbound: client certificate contains disallowed OCSPServer (%s)", cert.OCSPServer[0])
	}
	if len(cert.CRLDistributionPoints) > 0 {
		return fmt.Errorf("inbound: client certificate contains disallowed CRLDistributionPoints (%s)", cert.CRLDistributionPoints[0])
	}
	return nil
}

func subjectFromClientCert(cert *x509.Certificate) pipeline.Subject {
	sum := sha256.Sum256(cert.Raw)
	fp := hex.EncodeToString(sum[:])

	tags := map[string]string{
		"sha256": fp,
	}
	if cert.Subject.CommonName != "" {
		tags["cn"] = cert.Subject.CommonName
	}
	if len(cert.DNSNames) > 0 {
		tags["san_dns"] = strings.Join(cert.DNSNames, ",")
		tags["san"] = cert.DNSNames[0]
	}
	if len(cert.EmailAddresses) > 0 {
		tags["san_email"] = strings.Join(cert.EmailAddresses, ",")
		if tags["san"] == "" {
			tags["san"] = cert.EmailAddresses[0]
		}
	}
	if len(cert.URIs) > 0 {
		uris := make([]string, 0, len(cert.URIs))
		for _, u := range cert.URIs {
			if u != nil {
				uris = append(uris, u.String())
			}
		}
		if len(uris) > 0 {
			tags["san_uri"] = strings.Join(uris, ",")
			if tags["san"] == "" {
				tags["san"] = uris[0]
			}
		}
	}

	id := cert.Subject.CommonName
	if id == "" && len(cert.DNSNames) > 0 {
		id = cert.DNSNames[0]
	}
	if id == "" && len(cert.EmailAddresses) > 0 {
		id = cert.EmailAddresses[0]
	}
	if id == "" && tags["san_uri"] != "" {
		id = strings.SplitN(tags["san_uri"], ",", 2)[0]
	}
	if id == "" && cert.SerialNumber != nil {
		id = cert.SerialNumber.String()
	}
	if id == "" {
		id = fp
	}

	return pipeline.Subject{
		ID:         id,
		AuthMethod: "mtls",
		Tags:       tags,
	}
}

func buildMasqueradeFallback(fb *FallbackSpec) (http.Handler, *http.Transport, error) {
	if fb != nil && strings.TrimSpace(fb.Addr) != "" {
		rawAddr := strings.TrimSpace(fb.Addr)
		var targetURL *url.URL
		if strings.Contains(rawAddr, "://") {
			u, err := url.Parse(rawAddr)
			if err != nil {
				return nil, nil, fmt.Errorf("inbound: invalid fallback.addr %q: %w", rawAddr, err)
			}
			if u.Host == "" {
				return nil, nil, fmt.Errorf("inbound: fallback.addr %q missing host", rawAddr)
			}
			targetURL = u
		} else {
			scheme := "http"
			if fb.TLS {
				scheme = "https"
			}
			targetURL = &url.URL{
				Scheme: scheme,
				Host:   rawAddr,
			}
		}

		tr := http.DefaultTransport.(*http.Transport).Clone()
		if fb.TLS || strings.EqualFold(targetURL.Scheme, "https") {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: strings.TrimSpace(fb.ServerName),
			}
		}

		serverName := strings.TrimSpace(fb.ServerName)
		rp := &httputil.ReverseProxy{
			Transport: tr,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(targetURL)
				if serverName != "" {
					pr.Out.Host = serverName
				} else if pr.In != nil && pr.In.Host != "" && pr.In.Method != http.MethodConnect {
					pr.Out.Host = pr.In.Host
				}
				if pr.In != nil && pr.In.Method == http.MethodConnect {
					pr.Out.Method = http.MethodGet
					pr.Out.URL.Path = "/"
					pr.Out.URL.RawPath = ""
					pr.Out.ContentLength = 0
					pr.Out.Body = http.NoBody
				}
				pr.Out.Header.Del("Proxy-Authorization")
				pr.Out.Header.Del("Proxy-Connection")
			},
			ModifyResponse: func(resp *http.Response) error {
				resp.Header.Del("Proxy-Authenticate")
				return nil
			},
		}
		return rp, tr, nil
	}

	if fb != nil && strings.TrimSpace(fb.RootDir) != "" {
		fs := http.FileServer(http.Dir(strings.TrimSpace(fb.RootDir)))
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				clone := r.Clone(r.Context())
				clone.Method = http.MethodGet
				clone.URL.Path = "/"
				clone.RequestURI = "/"
				fs.ServeHTTP(w, clone)
				return
			}
			fs.ServeHTTP(w, r)
		})
		return h, nil, nil
	}

	statusCode := http.StatusOK
	if fb != nil && fb.StatusCode > 0 {
		statusCode = fb.StatusCode
	}
	htmlBody := defaultFallbackHTML
	if fb != nil && fb.StaticHTML != "" {
		htmlBody = fb.StaticHTML
	}

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(statusCode)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, htmlBody)
		}
	})
	return h, nil, nil
}
