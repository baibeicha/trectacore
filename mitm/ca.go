// Package mitm implements on-the-fly TLS certificate generation and
// HTTP/HTTPS CONNECT interception with domain bypass and exchange telemetry.
package mitm

import (
	"bytes"
	"container/list"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultCAValidFor   = 365 * 24 * time.Hour
	defaultLeafValidFor = 24 * time.Hour
	defaultCacheMaxSize = 1024
	defaultCacheTTL     = 12 * time.Hour
)

// CA manages a Root Certificate Authority and mints/caches leaf TLS certificates
// for intercepted hosts.
type CA struct {
	cert    *x509.Certificate
	key     crypto.Signer
	certPEM []byte
	keyPEM  []byte

	mu       sync.Mutex
	cache    map[string]*list.Element
	lru      *list.List
	maxCache int
	cacheTTL time.Duration

	sf singleflightGroup
}

type certCacheEntry struct {
	host      string
	cert      *tls.Certificate
	expiresAt time.Time
}

type singleflightCall struct {
	wg  sync.WaitGroup
	val *tls.Certificate
	err error
}

type singleflightGroup struct {
	mu sync.Mutex
	m  map[string]*singleflightCall
}

func (g *singleflightGroup) do(key string, fn func() (*tls.Certificate, error)) (*tls.Certificate, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*singleflightCall)
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err
	}
	c := &singleflightCall{}
	c.wg.Add(1)
	g.m[key] = c
	g.mu.Unlock()

	c.val, c.err = fn()
	c.wg.Done()

	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()

	return c.val, c.err
}

// GenerateCA creates a new ECDSA P-256 Root CA certificate and private key.
func GenerateCA(commonName string, validFor time.Duration) (*CA, error) {
	if strings.TrimSpace(commonName) == "" {
		commonName = "Trecta Root CA"
	}
	if validFor <= 0 {
		validFor = defaultCAValidFor
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("mitm: generate ca key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Trecta MITM CA"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("mitm: create ca cert: %w", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("mitm: parse ca cert: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("mitm: marshal ca key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	return newCA(cert, key, certPEM, keyPEM), nil
}

// LoadCA loads an existing Root CA certificate and private key from PEM files.
func LoadCA(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("mitm: read ca cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("mitm: read ca key: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, errors.New("mitm: invalid ca cert PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mitm: parse ca cert: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("mitm: invalid ca key PEM")
	}
	signer, err := parsePrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mitm: parse ca key: %w", err)
	}

	return newCA(cert, signer, certPEM, keyPEM), nil
}

func newCA(cert *x509.Certificate, key crypto.Signer, certPEM, keyPEM []byte) *CA {
	return &CA{
		cert:     cert,
		key:      key,
		certPEM:  bytes.Clone(certPEM),
		keyPEM:   bytes.Clone(keyPEM),
		cache:    make(map[string]*list.Element),
		lru:      list.New(),
		maxCache: defaultCacheMaxSize,
		cacheTTL: defaultCacheTTL,
	}
}

// SaveCA writes the Root CA certificate and private key in PEM format to disk.
func (ca *CA) SaveCA(certPath, keyPath string) error {
	if ca == nil {
		return errors.New("mitm: nil CA")
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return fmt.Errorf("mitm: mkdir cert dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return fmt.Errorf("mitm: mkdir key dir: %w", err)
	}
	if err := os.WriteFile(certPath, ca.certPEM, 0o644); err != nil {
		return fmt.Errorf("mitm: write ca cert: %w", err)
	}
	if err := os.WriteFile(keyPath, ca.keyPEM, 0o600); err != nil {
		return fmt.Errorf("mitm: write ca key: %w", err)
	}
	return nil
}

// CertPEM returns a copy of the Root CA certificate in PEM encoding.
func (ca *CA) CertPEM() []byte {
	if ca == nil {
		return nil
	}
	return bytes.Clone(ca.certPEM)
}

// CertForHost returns a cached or newly minted leaf TLS certificate for host,
// signed by this CA using ECDSA P-256.
func (ca *CA) CertForHost(host string) (*tls.Certificate, error) {
	if ca == nil {
		return nil, errors.New("mitm: nil CA")
	}
	norm := normalizeMITMHost(host)
	if norm == "" {
		return nil, errors.New("mitm: empty host")
	}

	if cert := ca.getCached(norm); cert != nil {
		return cert, nil
	}

	return ca.sf.do(norm, func() (*tls.Certificate, error) {
		if cert := ca.getCached(norm); cert != nil {
			return cert, nil
		}
		cert, expiresAt, err := ca.mintLeaf(norm)
		if err != nil {
			return nil, err
		}
		ca.putCached(norm, cert, expiresAt)
		return cert, nil
	})
}

func (ca *CA) getCached(host string) *tls.Certificate {
	now := time.Now()
	ca.mu.Lock()
	defer ca.mu.Unlock()

	elem, ok := ca.cache[host]
	if !ok {
		return nil
	}
	entry := elem.Value.(*certCacheEntry)
	if !now.Before(entry.expiresAt) {
		ca.lru.Remove(elem)
		delete(ca.cache, host)
		return nil
	}
	ca.lru.MoveToFront(elem)
	return entry.cert
}

func (ca *CA) putCached(host string, cert *tls.Certificate, certExpiry time.Time) {
	ttlExpiry := time.Now().Add(ca.cacheTTL)
	if certExpiry.Before(ttlExpiry) {
		ttlExpiry = certExpiry
	}

	ca.mu.Lock()
	defer ca.mu.Unlock()

	if elem, ok := ca.cache[host]; ok {
		entry := elem.Value.(*certCacheEntry)
		entry.cert = cert
		entry.expiresAt = ttlExpiry
		ca.lru.MoveToFront(elem)
		return
	}

	entry := &certCacheEntry{
		host:      host,
		cert:      cert,
		expiresAt: ttlExpiry,
	}
	elem := ca.lru.PushFront(entry)
	ca.cache[host] = elem

	for ca.lru.Len() > ca.maxCache {
		back := ca.lru.Back()
		if back == nil {
			break
		}
		evicted := ca.lru.Remove(back).(*certCacheEntry)
		delete(ca.cache, evicted.host)
	}
}

func (ca *CA) mintLeaf(host string) (*tls.Certificate, time.Time, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("mitm: generate leaf key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, time.Time{}, err
	}

	now := time.Now()
	notAfter := now.Add(defaultLeafValidFor)
	if ca.cert.NotAfter.Before(notAfter) {
		notAfter = ca.cert.NotAfter
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		tmpl.IPAddresses = []net.IP{ip.AsSlice()}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("mitm: sign leaf cert: %w", err)
	}

	leafCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("mitm: parse leaf cert: %w", err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	return tlsCert, notAfter, nil
}

func parsePrivateKey(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
		return nil, errors.New("unsupported PKCS8 key type")
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	return nil, errors.New("unrecognized private key format")
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("mitm: generate serial: %w", err)
	}
	return serial, nil
}

func normalizeMITMHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}
