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
	"time"

	"github.com/baibeicha/trectacore/pipeline"
)

const (
	socks4Version       = 0x04
	socks4CmdConnect    = 0x01
	socks4RepGranted    = 0x5A
	socks4RepRejected   = 0x5B
	socks4MaxStringSize = 512
)

func (m *Mixed) serveSOCKS4(ctx context.Context, pc *PeekConn) error {
	if pc != nil && pc.RemoteAddr() != nil {
		ctx = pipeline.WithClientAddr(ctx, pc.RemoteAddr().String())
		ctx = context.WithValue(ctx, http.LocalAddrContextKey, pc.LocalAddr())
	}
	var hdr [8]byte
	if _, err := io.ReadFull(pc, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socks4Version {
		return fmt.Errorf("socks4: unexpected version 0x%02x", hdr[0])
	}

	cmd := hdr[1]
	port := binary.BigEndian.Uint16(hdr[2:4])
	ip := net.IPv4(hdr[4], hdr[5], hdr[6], hdr[7])

	userID, err := readNullString(pc, socks4MaxStringSize)
	if err != nil {
		return err
	}

	var host string
	// SOCKS4a: 0.0.0.x with x != 0 signals a domain name follows USERID.
	if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0 {
		host, err = readNullString(pc, socks4MaxStringSize)
		if err != nil {
			return err
		}
	} else {
		host = ip.String()
	}

	if cmd != socks4CmdConnect {
		_ = writeSOCKS4Reply(pc, socks4RepRejected, nil)
		return fmt.Errorf("socks4: unsupported command 0x%02x", cmd)
	}

	subj := pipeline.ParseUsernameRouting(userID)
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))

	targetConn, err := m.Backend.DialTarget(ctx, subj, "tcp", targetAddr)
	if err != nil {
		_ = writeSOCKS4Reply(pc, socks4RepRejected, nil)
		return err
	}

	if err := writeSOCKS4Reply(pc, socks4RepGranted, targetConn.LocalAddr()); err != nil {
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
}

func readNullString(r io.Reader, maxLen int) (string, error) {
	var buf []byte
	var b [1]byte
	for len(buf) < maxLen {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		if b[0] == 0x00 {
			return string(buf), nil
		}
		buf = append(buf, b[0])
	}
	return "", errors.New("socks4: string exceeds maximum length")
}

func writeSOCKS4Reply(w io.Writer, status byte, localAddr net.Addr) error {
	var rep [8]byte
	rep[0] = 0x00
	rep[1] = status
	if tcpAddr, ok := localAddr.(*net.TCPAddr); ok && tcpAddr != nil {
		binary.BigEndian.PutUint16(rep[2:4], uint16(tcpAddr.Port))
		if ip4 := tcpAddr.IP.To4(); ip4 != nil {
			copy(rep[4:8], ip4)
		}
	}
	_, err := w.Write(rep[:])
	return err
}
