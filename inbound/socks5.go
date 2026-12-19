package inbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/baibeicha/trectacore/pipeline"
)

const (
	socks5Version = 0x05

	socks5AuthNone     = 0x00
	socks5AuthUserPass = 0x02
	socks5AuthNoAccept = 0xFF

	socks5UserPassVersion = 0x01
	socks5AuthSuccess     = 0x00
	socks5AuthFailure     = 0x01

	socks5CmdConnect      = 0x01
	socks5CmdUDPAssociate = 0x03

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSucceeded            = 0x00
	socks5RepGeneralFailure       = 0x01
	socks5RepCommandNotSupported  = 0x07
	socks5RepAddrTypeNotSupported = 0x08

	maxUDPPacketSize = 65535
)

func (m *Mixed) serveSOCKS5(ctx context.Context, pc *PeekConn) error {
	if pc != nil && pc.RemoteAddr() != nil {
		ctx = pipeline.WithClientAddr(ctx, pc.RemoteAddr().String())
		ctx = context.WithValue(ctx, http.LocalAddrContextKey, pc.LocalAddr())
	}
	subj, err := m.negotiateSOCKS5Auth(pc)
	if err != nil {
		return err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(pc, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socks5Version {
		return fmt.Errorf("socks5: unexpected request version 0x%02x", hdr[0])
	}

	cmd := hdr[1]
	atyp := hdr[3]

	host, ip, port, err := readSOCKS5Addr(pc, atyp)
	if err != nil {
		_ = writeSOCKS5Reply(pc, socks5RepAddrTypeNotSupported, nil)
		return err
	}

	switch cmd {
	case socks5CmdConnect:
		targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))
		targetConn, err := m.Backend.DialTarget(ctx, subj, "tcp", targetAddr)
		if err != nil {
			_ = writeSOCKS5Reply(pc, socks5RepGeneralFailure, nil)
			return err
		}
		if err := writeSOCKS5Reply(pc, socks5RepSucceeded, targetConn.LocalAddr()); err != nil {
			_ = targetConn.Close()
			return err
		}

		tunnelCtx, cancelTunnel := context.WithCancel(ctx)
		defer cancelTunnel()
		unregister := m.tunnelRegistry().Register(subj.ID, host, func(string) {
			cancelTunnel()
			_ = pc.Close()
			_ = targetConn.Close()
		})
		defer unregister()

		_ = pc.SetReadDeadline(time.Time{})
		return relayConn(tunnelCtx, pc, targetConn)

	case socks5CmdUDPAssociate:
		_ = pc.SetReadDeadline(time.Time{})
		return m.serveSOCKS5UDP(ctx, pc, subj, ip, port)

	default:
		_ = writeSOCKS5Reply(pc, socks5RepCommandNotSupported, nil)
		return fmt.Errorf("socks5: unsupported command 0x%02x", cmd)
	}
}

func (m *Mixed) negotiateSOCKS5Auth(pc *PeekConn) (pipeline.Subject, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(pc, hdr[:]); err != nil {
		return pipeline.Subject{}, err
	}
	if hdr[0] != socks5Version {
		return pipeline.Subject{}, fmt.Errorf("socks5: unexpected version 0x%02x", hdr[0])
	}

	nMethods := int(hdr[1])
	if nMethods == 0 {
		_, _ = pc.Write([]byte{socks5Version, socks5AuthNoAccept})
		return pipeline.Subject{}, errors.New("socks5: no auth methods offered")
	}

	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(pc, methods); err != nil {
		return pipeline.Subject{}, err
	}

	hasNone, hasUserPass := false, false
	for _, method := range methods {
		switch method {
		case socks5AuthNone:
			hasNone = true
		case socks5AuthUserPass:
			hasUserPass = true
		}
	}

	auth := m.authenticator()
	requireAuth := m.RequireAuth || (auth != nil && auth.Required())

	chosen := byte(socks5AuthNoAccept)
	switch {
	case hasUserPass:
		chosen = socks5AuthUserPass
	case hasNone && !requireAuth:
		chosen = socks5AuthNone
	}

	if _, err := pc.Write([]byte{socks5Version, chosen}); err != nil {
		return pipeline.Subject{}, err
	}
	if chosen == socks5AuthNoAccept {
		return pipeline.Subject{}, errors.New("socks5: no acceptable auth method")
	}
	if chosen == socks5AuthNone {
		return pipeline.Subject{AuthMethod: "none"}, nil
	}

	return m.readSOCKS5UserPass(pc)
}

func (m *Mixed) readSOCKS5UserPass(pc *PeekConn) (pipeline.Subject, error) {
	var verLen [2]byte
	if _, err := io.ReadFull(pc, verLen[:]); err != nil {
		return pipeline.Subject{}, err
	}
	if verLen[0] != socks5UserPassVersion {
		_, _ = pc.Write([]byte{socks5UserPassVersion, socks5AuthFailure})
		return pipeline.Subject{}, fmt.Errorf("socks5: unexpected auth version 0x%02x", verLen[0])
	}

	uname := make([]byte, int(verLen[1]))
	if _, err := io.ReadFull(pc, uname); err != nil {
		return pipeline.Subject{}, err
	}

	var pLen [1]byte
	if _, err := io.ReadFull(pc, pLen[:]); err != nil {
		return pipeline.Subject{}, err
	}
	passwd := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(pc, passwd); err != nil {
		return pipeline.Subject{}, err
	}

	username := string(uname)
	password := string(passwd)
	auth := m.authenticator()
	if auth != nil && (auth.hasCredentials() || auth.Required() || m.RequireAuth) {
		subj, ok := auth.authenticateSOCKS5(username, password, m.RequireAuth)
		if !ok {
			_, _ = pc.Write([]byte{socks5UserPassVersion, socks5AuthFailure})
			return pipeline.Subject{}, errors.New("socks5: authentication failed")
		}
		if _, err := pc.Write([]byte{socks5UserPassVersion, socks5AuthSuccess}); err != nil {
			return pipeline.Subject{}, err
		}
		return subj, nil
	}

	if m.SOCKS5Auth != nil {
		if !m.SOCKS5Auth(username, password) {
			_, _ = pc.Write([]byte{socks5UserPassVersion, socks5AuthFailure})
			return pipeline.Subject{}, errors.New("socks5: authentication failed")
		}
		if _, err := pc.Write([]byte{socks5UserPassVersion, socks5AuthSuccess}); err != nil {
			return pipeline.Subject{}, err
		}
		return pipeline.ParseUsernameRouting(username), nil
	}

	if m.RequireAuth {
		_, _ = pc.Write([]byte{socks5UserPassVersion, socks5AuthFailure})
		return pipeline.Subject{}, errors.New("socks5: authentication failed")
	}

	if _, err := pc.Write([]byte{socks5UserPassVersion, socks5AuthSuccess}); err != nil {
		return pipeline.Subject{}, err
	}
	return pipeline.ParseUsernameRouting(username), nil
}

func readSOCKS5Addr(r io.Reader, atyp byte) (host string, ip net.IP, port uint16, err error) {
	switch atyp {
	case socks5AtypIPv4:
		var buf [4]byte
		if _, err = io.ReadFull(r, buf[:]); err != nil {
			return "", nil, 0, err
		}
		ip = net.IP(buf[:])
		host = ip.String()
	case socks5AtypIPv6:
		var buf [16]byte
		if _, err = io.ReadFull(r, buf[:]); err != nil {
			return "", nil, 0, err
		}
		ip = net.IP(buf[:])
		host = ip.String()
	case socks5AtypDomain:
		var l [1]byte
		if _, err = io.ReadFull(r, l[:]); err != nil {
			return "", nil, 0, err
		}
		domain := make([]byte, int(l[0]))
		if _, err = io.ReadFull(r, domain); err != nil {
			return "", nil, 0, err
		}
		host = string(domain)
	default:
		return "", nil, 0, fmt.Errorf("socks5: unsupported address type 0x%02x", atyp)
	}

	var portBuf [2]byte
	if _, err = io.ReadFull(r, portBuf[:]); err != nil {
		return "", nil, 0, err
	}
	port = binary.BigEndian.Uint16(portBuf[:])
	return host, ip, port, nil
}

func writeSOCKS5Reply(w io.Writer, rep byte, bindAddr net.Addr) error {
	var pkt [22]byte // max size for IPv6 reply
	pkt[0] = socks5Version
	pkt[1] = rep
	pkt[2] = 0x00

	var ip net.IP
	var port int
	switch a := bindAddr.(type) {
	case *net.TCPAddr:
		if a != nil {
			ip = a.IP
			port = a.Port
		}
	case *net.UDPAddr:
		if a != nil {
			ip = a.IP
			port = a.Port
		}
	}

	if ip4 := ip.To4(); ip4 != nil {
		pkt[3] = socks5AtypIPv4
		copy(pkt[4:8], ip4)
		binary.BigEndian.PutUint16(pkt[8:10], uint16(port))
		_, err := w.Write(pkt[:10])
		return err
	}
	if ip16 := ip.To16(); ip16 != nil {
		pkt[3] = socks5AtypIPv6
		copy(pkt[4:20], ip16)
		binary.BigEndian.PutUint16(pkt[20:22], uint16(port))
		_, err := w.Write(pkt[:22])
		return err
	}

	pkt[3] = socks5AtypIPv4
	// IPv4 0.0.0.0 + port 0
	_, err := w.Write(pkt[:10])
	return err
}

var socks5UDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxUDPPacketSize)
		return &b
	},
}

func (m *Mixed) serveSOCKS5UDP(ctx context.Context, pc *PeekConn, subj pipeline.Subject, expectedIP net.IP, _ uint16) error {
	bindHost := "0.0.0.0"
	if tcpAddr, ok := pc.LocalAddr().(*net.TCPAddr); ok && tcpAddr != nil && tcpAddr.IP != nil {
		bindHost = tcpAddr.IP.String()
	}

	udpConn, err := net.ListenPacket("udp", net.JoinHostPort(bindHost, "0"))
	if err != nil {
		_ = writeSOCKS5Reply(pc, socks5RepGeneralFailure, nil)
		return err
	}
	defer udpConn.Close()

	outPkt, err := m.Backend.DialPacket(ctx, subj)
	if err != nil {
		_ = writeSOCKS5Reply(pc, socks5RepGeneralFailure, nil)
		return err
	}
	defer outPkt.Close()

	if err := writeSOCKS5Reply(pc, socks5RepSucceeded, udpConn.LocalAddr()); err != nil {
		return err
	}

	udpCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	unregister := m.tunnelRegistry().Register(subj.ID, "", func(string) {
		cancel()
		_ = udpConn.Close()
		_ = outPkt.Close()
		_ = pc.Close()
	})
	defer unregister()

	go func() {
		<-udpCtx.Done()
		_ = udpConn.Close()
		_ = outPkt.Close()
		_ = pc.Close()
	}()

	var (
		clientMu   sync.Mutex
		clientAddr net.Addr
		wg         sync.WaitGroup
	)
	wg.Add(3)

	// RFC 1928: A UDP association terminates when the TCP control connection closes.
	go func() {
		defer wg.Done()
		defer cancel()
		var buf [1]byte
		for {
			if _, err := pc.Read(buf[:]); err != nil {
				return
			}
		}
	}()

	targetResolver, hasTargetResolver := m.Backend.(PacketTargetResolver)

	// Client -> Target
	go func() {
		defer wg.Done()
		defer cancel()
		bufPtr := socks5UDPBufPool.Get().(*[]byte)
		defer socks5UDPBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			n, raddr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if expectedIP != nil && !expectedIP.IsUnspecified() {
				if uaddr, ok := raddr.(*net.UDPAddr); ok && !uaddr.IP.Equal(expectedIP) {
					continue
				}
			}
			host, ip, port, payload, ok := parseSOCKS5UDPPacket(buf[:n])
			if !ok {
				continue
			}

			var dstAddr *net.UDPAddr
			if hasTargetResolver {
				targetHost := host
				if targetHost == "" && ip != nil {
					targetHost = ip.String()
				}
				dstAddr, err = targetResolver.ResolvePacketTarget(udpCtx, subj, targetHost, port)
				if err != nil || dstAddr == nil {
					continue
				}
			} else if ip != nil {
				dstAddr = &net.UDPAddr{IP: ip, Port: int(port)}
			} else {
				dstAddr, err = net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
				if err != nil {
					continue
				}
			}

			clientMu.Lock()
			clientAddr = raddr
			clientMu.Unlock()

			_, _ = outPkt.WriteTo(payload, dstAddr)
		}
	}()

	// Target -> Client
	go func() {
		defer wg.Done()
		defer cancel()
		bufPtr := socks5UDPBufPool.Get().(*[]byte)
		defer socks5UDPBufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			n, srcAddr, err := outPkt.ReadFrom(buf)
			if err != nil {
				return
			}
			clientMu.Lock()
			targetClient := clientAddr
			clientMu.Unlock()
			if targetClient == nil {
				continue
			}

			pkt := buildSOCKS5UDPPacket(srcAddr, buf[:n])
			_, _ = udpConn.WriteTo(pkt, targetClient)
		}
	}()

	wg.Wait()
	return nil
}

func parseSOCKS5UDPPacket(b []byte) (string, net.IP, uint16, []byte, bool) {
	if len(b) < 4 {
		return "", nil, 0, nil, false
	}
	// RSV (2 bytes) + FRAG (1 byte): drop fragmented packets (FRAG != 0).
	if b[0] != 0x00 || b[1] != 0x00 || b[2] != 0x00 {
		return "", nil, 0, nil, false
	}

	atyp := b[3]
	pos := 4
	var host string
	var ip net.IP

	switch atyp {
	case socks5AtypIPv4:
		if len(b) < pos+4+2 {
			return "", nil, 0, nil, false
		}
		ip = net.IP(append([]byte(nil), b[pos:pos+4]...))
		pos += 4
	case socks5AtypIPv6:
		if len(b) < pos+16+2 {
			return "", nil, 0, nil, false
		}
		ip = net.IP(append([]byte(nil), b[pos:pos+16]...))
		pos += 16
	case socks5AtypDomain:
		if len(b) < pos+1 {
			return "", nil, 0, nil, false
		}
		dlen := int(b[pos])
		pos++
		if dlen == 0 || len(b) < pos+dlen+2 {
			return "", nil, 0, nil, false
		}
		host = string(b[pos : pos+dlen])
		pos += dlen
	default:
		return "", nil, 0, nil, false
	}

	port := binary.BigEndian.Uint16(b[pos : pos+2])
	pos += 2
	if port == 0 {
		return "", nil, 0, nil, false
	}
	payload := b[pos:]

	return host, ip, port, payload, true
}

func buildSOCKS5UDPPacket(src net.Addr, payload []byte) []byte {
	var ip net.IP
	var port int
	if uaddr, ok := src.(*net.UDPAddr); ok && uaddr != nil {
		ip = uaddr.IP
		port = uaddr.Port
	}

	if ip4 := ip.To4(); ip4 != nil {
		pkt := make([]byte, 10+len(payload))
		pkt[3] = socks5AtypIPv4
		copy(pkt[4:8], ip4)
		binary.BigEndian.PutUint16(pkt[8:10], uint16(port))
		copy(pkt[10:], payload)
		return pkt
	}
	if ip16 := ip.To16(); ip16 != nil {
		pkt := make([]byte, 22+len(payload))
		pkt[3] = socks5AtypIPv6
		copy(pkt[4:20], ip16)
		binary.BigEndian.PutUint16(pkt[20:22], uint16(port))
		copy(pkt[22:], payload)
		return pkt
	}

	pkt := make([]byte, 10+len(payload))
	pkt[3] = socks5AtypIPv4
	copy(pkt[10:], payload)
	return pkt
}
