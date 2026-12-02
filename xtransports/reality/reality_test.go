package reality

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/transport"
	utls "github.com/refraction-networking/utls"
)

func TestSelectFingerprint(t *testing.T) {
	cases := []struct {
		name    string
		want    utls.ClientHelloID
		wantErr bool
	}{
		{name: "", want: utls.HelloChrome_Auto},
		{name: "chrome", want: utls.HelloChrome_Auto},
		{name: "Firefox", want: utls.HelloFirefox_Auto},
		{name: "safari", want: utls.HelloSafari_Auto},
		{name: "IOS", want: utls.HelloIOS_Auto},
		{name: "random", want: utls.HelloRandomized},
		{name: "unknown", wantErr: true},
	}

	for _, tc := range cases {
		got, err := SelectFingerprint(tc.name)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("SelectFingerprint(%q): expected error", tc.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("SelectFingerprint(%q): %v", tc.name, err)
		}
		if got.Client != tc.want.Client || got.Version != tc.want.Version {
			t.Fatalf("SelectFingerprint(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseUUIDPublicKeyShortID(t *testing.T) {
	uuid, err := ParseUUID("11223344-5566-7788-99aa-bbccddeeff00")
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	if uuid[0] != 0x11 || uuid[15] != 0x00 {
		t.Fatalf("unexpected UUID bytes: %x", uuid)
	}
	if _, err := ParseUUID("bad-uuid"); err == nil {
		t.Fatal("expected error for invalid UUID")
	}

	rawKey := make([]byte, 32)
	for i := range rawKey {
		rawKey[i] = byte(i)
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding} {
		dec, err := DecodePublicKey(enc.EncodeToString(rawKey))
		if err != nil || !bytes.Equal(dec, rawKey) {
			t.Fatalf("DecodePublicKey failed: err=%v", err)
		}
	}
	if _, err := DecodePublicKey("short"); err == nil {
		t.Fatal("expected error for short public key")
	}

	sid, err := ParseShortID("01ab23")
	if err != nil {
		t.Fatalf("ParseShortID: %v", err)
	}
	if sid != [8]byte{0x01, 0xab, 0x23, 0, 0, 0, 0, 0} {
		t.Fatalf("unexpected shortID: %x", sid)
	}
	if _, err := ParseShortID("abc"); err == nil {
		t.Fatal("expected error for odd-length shortID")
	}
}

func TestX25519AndSessionIDDerivation(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	clientSecret, err := clientPriv.ECDH(serverPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	serverSecret, err := serverPriv.ECDH(clientPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	authKey, err := DeriveAuthKey(clientSecret, random[:20])
	if err != nil {
		t.Fatal(err)
	}
	serverAuthKey, err := DeriveAuthKey(serverSecret, random[:20])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(authKey, serverAuthKey) {
		t.Fatal("derived auth keys do not match")
	}

	shortID := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	now := time.Unix(1700000123, 0)
	aad := []byte("mock-client-hello-with-zeroed-session-id")

	sid, err := EncryptSessionID(authKey, random[20:32], shortID, now, aad)
	if err != nil {
		t.Fatal(err)
	}
	if len(sid) != 32 {
		t.Fatalf("expected 32-byte SessionId, got %d", len(sid))
	}

	block, err := aes.NewCipher(serverAuthKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := gcm.Open(nil, random[20:32], sid, aad)
	if err != nil {
		t.Fatalf("server failed to decrypt SessionId: %v", err)
	}
	gotTime := binary.BigEndian.Uint32(plain[4:8])
	if gotTime != uint32(now.Unix()) {
		t.Fatalf("timestamp mismatch: got %d, want %d", gotTime, now.Unix())
	}
	if !bytes.Equal(plain[8:16], shortID[:]) {
		t.Fatalf("shortID mismatch: got %x, want %x", plain[8:16], shortID)
	}
}

func TestBuildVLESSHeader(t *testing.T) {
	uuid, _ := ParseUUID("11223344-5566-7788-99aa-bbccddeeff00")
	hdr, _, err := buildVLESSHeader(uuid, "xtls-rprx-vision", vlessCmdTCP, "example.com:443")
	if err != nil {
		t.Fatalf("buildVLESSHeader: %v", err)
	}
	if hdr[0] != vlessVersion {
		t.Fatalf("version = %d, want 0", hdr[0])
	}
	if !bytes.Equal(hdr[1:17], uuid[:]) {
		t.Fatalf("uuid mismatch")
	}
	addonLen := int(hdr[17])
	if addonLen != 2+len("xtls-rprx-vision") {
		t.Fatalf("addonLen = %d, want %d", addonLen, 2+len("xtls-rprx-vision"))
	}
	pos := 18 + addonLen
	if hdr[pos] != vlessCmdTCP {
		t.Fatalf("cmd = %d, want %d", hdr[pos], vlessCmdTCP)
	}
	if binary.BigEndian.Uint16(hdr[pos+1:pos+3]) != 443 {
		t.Fatalf("port mismatch")
	}
	if hdr[pos+3] != vlessAddrDomain {
		t.Fatalf("addrType = %d, want %d", hdr[pos+3], vlessAddrDomain)
	}
}

// replayConn prepends already-read bytes before delegating to the underlying net.Conn.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func startMockREALITYServer(t *testing.T, serverPriv *ecdh.PrivateKey, wantShortID [8]byte) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockREALITYConn(t, rawConn, serverPriv, wantShortID)
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func handleMockREALITYConn(t *testing.T, rawConn net.Conn, serverPriv *ecdh.PrivateKey, wantShortID [8]byte) {
	defer rawConn.Close()

	// Read the first TLS record (ClientHello).
	var recHdr [5]byte
	if _, err := io.ReadFull(rawConn, recHdr[:]); err != nil {
		return
	}
	recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
	hsMsg := make([]byte, recLen)
	if _, err := io.ReadFull(rawConn, hsMsg); err != nil {
		return
	}

	ch := utls.UnmarshalClientHello(hsMsg)
	if ch == nil {
		t.Errorf("server: failed to unmarshal ClientHello")
		return
	}
	if len(ch.SessionId) != 32 {
		t.Errorf("server: expected 32-byte SessionId, got %d", len(ch.SessionId))
		return
	}

	// Find client's X25519 key share (prefer pure X25519 if present, else X25519MLKEM768).
	var clientX25519 []byte
	for _, ks := range ch.KeyShares {
		if ks.Group == utls.X25519 && len(ks.Data) == 32 {
			clientX25519 = ks.Data
			break
		}
	}
	if clientX25519 == nil {
		for _, ks := range ch.KeyShares {
			if ks.Group == utls.X25519MLKEM768 && len(ks.Data) == 1216 {
				clientX25519 = ks.Data[1184:]
				break
			}
		}
	}
	if clientX25519 == nil {
		t.Errorf("server: client X25519 key share not found")
		return
	}

	clientPub, err := ecdh.X25519().NewPublicKey(clientX25519)
	if err != nil {
		t.Errorf("server: invalid client X25519 key: %v", err)
		return
	}
	sharedSecret, err := serverPriv.ECDH(clientPub)
	if err != nil {
		t.Errorf("server: ECDH: %v", err)
		return
	}
	authKey, err := DeriveAuthKey(sharedSecret, ch.Random[:20])
	if err != nil {
		t.Errorf("server: DeriveAuthKey: %v", err)
		return
	}

	// Reconstruct AAD by zeroing the 32-byte SessionId inside hsMsg.
	aad := make([]byte, len(hsMsg))
	copy(aad, hsMsg)
	// Handshake header (4) + Vers (2) + Random (32) + SessionIdLen (1) = offset 39.
	if len(aad) < 39+32 {
		t.Errorf("server: ClientHello too short")
		return
	}
	for i := 39; i < 39+32; i++ {
		aad[i] = 0
	}

	block, _ := aes.NewCipher(authKey)
	gcm, _ := cipher.NewGCM(block)
	plain, err := gcm.Open(nil, ch.Random[20:32], ch.SessionId, aad)
	if err != nil {
		t.Errorf("server: SessionId decryption failed: %v", err)
		return
	}
	if !bytes.Equal(plain[8:16], wantShortID[:]) {
		t.Errorf("server: shortID mismatch: got %x, want %x", plain[8:16], wantShortID)
		return
	}

	// Build ephemeral ECDSA P-256 cert with HMAC-SHA512(authKey, RawSubjectPublicKeyInfo) as its signature.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Errorf("server: GenerateKey: %v", err)
		return
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: ch.ServerName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{ch.ServerName},
	}
	derCert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecPriv.PublicKey, ecPriv)
	if err != nil {
		t.Errorf("server: CreateCertificate: %v", err)
		return
	}
	parsedCert, err := x509.ParseCertificate(derCert)
	if err != nil {
		t.Errorf("server: ParseCertificate: %v", err)
		return
	}

	// Replace the ASN.1 BIT STRING signature in derCert with HMAC-SHA512(authKey, RawSubjectPublicKeyInfo).
	mac := hmac.New(sha512.New, authKey)
	mac.Write(parsedCert.RawSubjectPublicKeyInfo)
	hmacSig := mac.Sum(nil)

	var signedCert struct {
		TBSCertificate     asn1.RawValue
		SignatureAlgorithm pkix.AlgorithmIdentifier
		SignatureValue     asn1.BitString
	}
	if _, err := asn1.Unmarshal(derCert, &signedCert); err != nil {
		t.Errorf("server: asn1.Unmarshal cert: %v", err)
		return
	}
	signedCert.SignatureValue = asn1.BitString{
		Bytes:     hmacSig,
		BitLength: len(hmacSig) * 8,
	}
	patchedDER, err := asn1.Marshal(signedCert)
	if err != nil {
		t.Errorf("server: asn1.Marshal cert: %v", err)
		return
	}

	replayBuf := append(append([]byte{}, recHdr[:]...), hsMsg...)
	rc := &replayConn{
		Conn: rawConn,
		r:    io.MultiReader(bytes.NewReader(replayBuf), rawConn),
	}

	tlsSrv := tls.Server(rc, &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{patchedDER},
				PrivateKey:  ecPriv,
			},
		},
	})
	if err := tlsSrv.Handshake(); err != nil {
		t.Errorf("server: tlsSrv.Handshake: %v", err)
		return
	}
	defer tlsSrv.Close()

	// Read VLESS v0 request header.
	var vlessHead [18]byte
	if _, err := io.ReadFull(tlsSrv, vlessHead[:]); err != nil {
		return
	}
	addonLen := int(vlessHead[17])
	if addonLen > 0 {
		if _, err := io.ReadFull(tlsSrv, make([]byte, addonLen)); err != nil {
			return
		}
	}
	var cmdPort [3]byte
	if _, err := io.ReadFull(tlsSrv, cmdPort[:]); err != nil {
		return
	}
	cmd := cmdPort[0]
	var atyp [1]byte
	if _, err := io.ReadFull(tlsSrv, atyp[:]); err != nil {
		return
	}
	switch atyp[0] {
	case vlessAddrIPv4:
		_, _ = io.ReadFull(tlsSrv, make([]byte, 4))
	case vlessAddrIPv6:
		_, _ = io.ReadFull(tlsSrv, make([]byte, 16))
	case vlessAddrDomain:
		var dlen [1]byte
		_, _ = io.ReadFull(tlsSrv, dlen[:])
		_, _ = io.ReadFull(tlsSrv, make([]byte, dlen[0]))
	}

	// Write VLESS v0 response header.
	if _, err := tlsSrv.Write([]byte{vlessVersion, 0x00}); err != nil {
		return
	}

	if cmd == vlessCmdTCP {
		_, _ = io.Copy(tlsSrv, tlsSrv)
		return
	}
	if cmd == vlessCmdUDP {
		for {
			var lbuf [2]byte
			if _, err := io.ReadFull(tlsSrv, lbuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lbuf[:]))
			pkt := make([]byte, n)
			if _, err := io.ReadFull(tlsSrv, pkt); err != nil {
				return
			}
			frame := append(lbuf[:], pkt...)
			if _, err := tlsSrv.Write(frame); err != nil {
				return
			}
		}
	}
}

func TestREALITYHandshakeAndVLESSFraming(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPubB64 := base64.RawURLEncoding.EncodeToString(serverPriv.PublicKey().Bytes())
	shortIDHex := "0102030405060708"
	wantShortID, _ := ParseShortID(shortIDHex)

	srvAddr, stop := startMockREALITYServer(t, serverPriv, wantShortID)
	defer stop()

	reg := transport.NewRegistry()
	Register(reg)

	var baseDialerCalls atomic.Int32
	baseDialer := &testBaseDialer{calls: &baseDialerCalls}

	for _, typ := range []string{"vless-reality", "reality"} {
		d, err := reg.Build(transport.Spec{
			Type:        typ,
			Addr:        srvAddr,
			UUID:        "11223344-5566-7788-99aa-bbccddeeff00",
			ServerName:  "www.example.com",
			PublicKey:   serverPubB64,
			ShortID:     shortIDHex,
			Fingerprint: "chrome",
			BaseDialer:  baseDialer,
		})
		if err != nil {
			t.Fatalf("reg.Build(%q): %v", typ, err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)

		// Test TCP stream over REALITY + VLESS.
		conn, err := d.DialContext(ctx, "tcp", "93.184.216.34:80")
		if err != nil {
			cancel()
			t.Fatalf("DialContext tcp: %v", err)
		}
		payload := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		if _, err := conn.Write(payload); err != nil {
			conn.Close()
			cancel()
			t.Fatalf("conn.Write: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			conn.Close()
			cancel()
			t.Fatalf("io.ReadFull: %v", err)
		}
		_ = conn.Close()
		if !bytes.Equal(got, payload) {
			cancel()
			t.Fatalf("TCP echo mismatch: got %q, want %q", got, payload)
		}

		// Test UDP PacketConn over REALITY + VLESS.
		pd, ok := d.(transport.PacketDialer)
		if !ok {
			cancel()
			t.Fatalf("Dialer does not implement transport.PacketDialer")
		}
		pc, err := pd.DialPacket(ctx, "8.8.8.8:53")
		if err != nil {
			cancel()
			t.Fatalf("DialPacket: %v", err)
		}
		udpPayload := []byte("dns-query-packet")
		if _, err := pc.WriteTo(udpPayload, &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53}); err != nil {
			pc.Close()
			cancel()
			t.Fatalf("WriteTo: %v", err)
		}
		buf := make([]byte, 64)
		n, _, err := pc.ReadFrom(buf)
		_ = pc.Close()
		cancel()
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		if !bytes.Equal(buf[:n], udpPayload) {
			t.Fatalf("UDP echo mismatch: got %q, want %q", buf[:n], udpPayload)
		}
	}

	if baseDialerCalls.Load() != 4 {
		t.Fatalf("expected 4 BaseDialer calls, got %d", baseDialerCalls.Load())
	}
}

type testBaseDialer struct {
	calls *atomic.Int32
}

func (d *testBaseDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.calls != nil {
		d.calls.Add(1)
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, addr)
}

func TestREALITYRejectsUntrustedServerCert(t *testing.T) {
	serverPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	serverPubB64 := base64.RawURLEncoding.EncodeToString(serverPriv.PublicKey().Bytes())

	// Start a standard TLS server (without REALITY HMAC cert signature) to simulate fallback/MITM.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "www.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"www.example.com"},
	}
	derCert, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, edPub, edPriv)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{derCert},
			PrivateKey:  edPriv,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()

	d, err := New(transport.Spec{
		Addr:        ln.Addr().String(),
		UUID:        "11223344-5566-7788-99aa-bbccddeeff00",
		ServerName:  "www.example.com",
		PublicKey:   serverPubB64,
		Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = d.DialContext(ctx, "tcp", "1.1.1.1:80")
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected TLS cert HMAC verification failure, got %v", err)
	}
}
