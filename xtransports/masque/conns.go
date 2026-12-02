package masque

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type masqueAddr struct {
	network string
	addr    string
}

func (a masqueAddr) Network() string { return a.network }
func (a masqueAddr) String() string  { return a.addr }

// h3StreamConn wraps an *http3.RequestStream as a net.Conn for HTTP/3 CONNECT TCP tunnels.
type h3StreamConn struct {
	str        *http3.RequestStream
	localAddr  net.Addr
	remoteAddr net.Addr
	closeOnce  sync.Once
}

func newH3StreamConn(str *http3.RequestStream, localAddr, remoteAddr net.Addr) *h3StreamConn {
	return &h3StreamConn{
		str:        str,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}
}

func (c *h3StreamConn) Read(b []byte) (int, error)         { return c.str.Read(b) }
func (c *h3StreamConn) Write(b []byte) (int, error)        { return c.str.Write(b) }
func (c *h3StreamConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *h3StreamConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *h3StreamConn) SetDeadline(t time.Time) error      { return c.str.SetDeadline(t) }
func (c *h3StreamConn) SetReadDeadline(t time.Time) error  { return c.str.SetReadDeadline(t) }
func (c *h3StreamConn) SetWriteDeadline(t time.Time) error { return c.str.SetWriteDeadline(t) }

func (c *h3StreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		err = c.str.Close()
	})
	return err
}

// udpPacketConn implements net.PacketConn and net.Conn over an RFC 9298 CONNECT-UDP tunnel,
// supporting both QUIC/HTTP3 Datagrams and HTTP/3 DATAGRAM capsule (0x00) fallback.
type udpPacketConn struct {
	str          *http3.RequestStream
	useDatagrams bool
	localAddr    net.Addr
	remoteAddr   net.Addr

	ctx    context.Context
	cancel context.CancelFunc
	recvCh chan []byte
	wg     sync.WaitGroup

	errMu   sync.Mutex
	readErr error

	writeMu sync.Mutex

	deadlineMu     sync.Mutex
	readDeadline   time.Time
	deadlineNotify chan struct{}

	closeOnce sync.Once
}

func newUDPPacketConn(str *http3.RequestStream, useDatagrams bool, localAddr, remoteAddr net.Addr) *udpPacketConn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &udpPacketConn{
		str:            str,
		useDatagrams:   useDatagrams,
		localAddr:      localAddr,
		remoteAddr:     remoteAddr,
		ctx:            ctx,
		cancel:         cancel,
		recvCh:         make(chan []byte, 256),
		deadlineNotify: make(chan struct{}),
	}
	c.wg.Add(1)
	go c.pumpCapsules()
	if useDatagrams {
		c.wg.Add(1)
		go c.pumpDatagrams()
	}
	return c
}

func (c *udpPacketConn) setReadErr(err error) {
	if err == nil {
		return
	}
	c.errMu.Lock()
	if c.readErr == nil {
		c.readErr = err
	}
	c.errMu.Unlock()
}

func (c *udpPacketConn) getReadErr() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.readErr != nil {
		return c.readErr
	}
	return net.ErrClosed
}

func (c *udpPacketConn) pushPacket(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case c.recvCh <- cp:
	case <-c.ctx.Done():
	}
}

func (c *udpPacketConn) pumpCapsules() {
	defer c.wg.Done()
	defer c.cancel()
	for {
		typ, payload, err := ReadCapsule(c.str)
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.setReadErr(io.EOF)
			} else {
				c.setReadErr(err)
			}
			return
		}
		if typ != CapsuleTypeDatagram {
			continue
		}
		ctxID, data, err := ParseDatagramPayload(payload)
		if err != nil || ctxID != 0 {
			continue
		}
		c.pushPacket(data)
	}
}

func (c *udpPacketConn) pumpDatagrams() {
	defer c.wg.Done()
	for {
		raw, err := c.str.ReceiveDatagram(c.ctx)
		if err != nil {
			return
		}
		ctxID, data, err := ParseDatagramPayload(raw)
		if err != nil || ctxID != 0 {
			continue
		}
		c.pushPacket(data)
	}
}

func (c *udpPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case pkt := <-c.recvCh:
			n := copy(p, pkt)
			if n < len(pkt) {
				return n, c.remoteAddr, io.ErrShortBuffer
			}
			return n, c.remoteAddr, nil
		default:
		}

		c.deadlineMu.Lock()
		dl := c.readDeadline
		notify := c.deadlineNotify
		c.deadlineMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, osTimeoutErr()
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case pkt := <-c.recvCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt)
			if n < len(pkt) {
				return n, c.remoteAddr, io.ErrShortBuffer
			}
			return n, c.remoteAddr, nil
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
		case <-timerCh:
			return 0, nil, osTimeoutErr()
		case <-c.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			select {
			case pkt := <-c.recvCh:
				n := copy(p, pkt)
				return n, c.remoteAddr, nil
			default:
				return 0, nil, c.getReadErr()
			}
		}
	}
}

func (c *udpPacketConn) Read(b []byte) (int, error) {
	n, _, err := c.ReadFrom(b)
	return n, err
}

func (c *udpPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Write(p)
}

func (c *udpPacketConn) Write(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	payload := AppendDatagramPayload(nil, 0, p)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if c.useDatagrams {
		if err := c.str.SendDatagram(payload); err == nil {
			return len(p), nil
		}
		// Fall back to DATAGRAM capsule if QUIC datagram send failed while stream is open.
		if c.ctx.Err() != nil {
			return 0, net.ErrClosed
		}
	}
	if err := WriteCapsule(c.str, CapsuleTypeDatagram, payload); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *udpPacketConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *udpPacketConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *udpPacketConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *udpPacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.deadlineNotify)
	c.deadlineNotify = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *udpPacketConn) SetWriteDeadline(t time.Time) error {
	return c.str.SetWriteDeadline(t)
}

func (c *udpPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.setReadErr(net.ErrClosed)
		c.cancel()
		c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		err = c.str.Close()
		c.wg.Wait()
	})
	return err
}

// IPTunnelConn represents an RFC 9484 CONNECT-IP tunnel session over HTTP/3.
// It exchanges raw IP packets via HTTP/3 DATAGRAM capsules (0x00) or QUIC datagrams,
// and tracks ADDRESS_ASSIGN (0x01) and ROUTE_ADVERTISEMENT (0x03) capsules.
type IPTunnelConn struct {
	str          *http3.RequestStream
	useDatagrams bool
	localAddr    net.Addr
	remoteAddr   net.Addr

	ctx    context.Context
	cancel context.CancelFunc
	recvCh chan []byte
	wg     sync.WaitGroup

	errMu   sync.Mutex
	readErr error

	writeMu sync.Mutex

	metaMu   sync.RWMutex
	assigned []netip.Prefix
	routes   []IPRoute

	deadlineMu     sync.Mutex
	readDeadline   time.Time
	deadlineNotify chan struct{}

	closeOnce sync.Once
}

func newIPTunnelConn(str *http3.RequestStream, useDatagrams bool, localAddr, remoteAddr net.Addr) *IPTunnelConn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &IPTunnelConn{
		str:            str,
		useDatagrams:   useDatagrams,
		localAddr:      localAddr,
		remoteAddr:     remoteAddr,
		ctx:            ctx,
		cancel:         cancel,
		recvCh:         make(chan []byte, 256),
		deadlineNotify: make(chan struct{}),
	}
	c.wg.Add(1)
	go c.pumpCapsules()
	if useDatagrams {
		c.wg.Add(1)
		go c.pumpDatagrams()
	}
	return c
}

func (c *IPTunnelConn) setReadErr(err error) {
	if err == nil {
		return
	}
	c.errMu.Lock()
	if c.readErr == nil {
		c.readErr = err
	}
	c.errMu.Unlock()
}

func (c *IPTunnelConn) getReadErr() error {
	c.errMu.Lock()
	defer c.errMu.Unlock()
	if c.readErr != nil {
		return c.readErr
	}
	return net.ErrClosed
}

func (c *IPTunnelConn) pushPacket(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case c.recvCh <- cp:
	case <-c.ctx.Done():
	}
}

func (c *IPTunnelConn) pumpCapsules() {
	defer c.wg.Done()
	defer c.cancel()
	for {
		typ, payload, err := ReadCapsule(c.str)
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.setReadErr(io.EOF)
			} else {
				c.setReadErr(err)
			}
			return
		}
		switch typ {
		case CapsuleTypeDatagram:
			ctxID, data, err := ParseDatagramPayload(payload)
			if err != nil || ctxID != 0 {
				continue
			}
			c.pushPacket(data)
		case CapsuleTypeAddressAssign:
			addrs, err := ParseAddressAssign(payload)
			if err != nil {
				continue
			}
			c.metaMu.Lock()
			for _, a := range addrs {
				c.assigned = append(c.assigned, a.Prefix)
			}
			c.metaMu.Unlock()
		case CapsuleTypeRouteAdvertisement:
			routes, err := ParseRouteAdvertisement(payload)
			if err != nil {
				continue
			}
			c.metaMu.Lock()
			c.routes = append(c.routes, routes...)
			c.metaMu.Unlock()
		}
	}
}

func (c *IPTunnelConn) pumpDatagrams() {
	defer c.wg.Done()
	for {
		raw, err := c.str.ReceiveDatagram(c.ctx)
		if err != nil {
			return
		}
		ctxID, data, err := ParseDatagramPayload(raw)
		if err != nil || ctxID != 0 {
			continue
		}
		c.pushPacket(data)
	}
}

// ReadPacket reads the next raw IP packet from the CONNECT-IP tunnel into buf.
func (c *IPTunnelConn) ReadPacket(buf []byte) (int, error) {
	for {
		select {
		case pkt := <-c.recvCh:
			n := copy(buf, pkt)
			if n < len(pkt) {
				return n, io.ErrShortBuffer
			}
			return n, nil
		default:
		}

		c.deadlineMu.Lock()
		dl := c.readDeadline
		notify := c.deadlineNotify
		c.deadlineMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, osTimeoutErr()
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case pkt := <-c.recvCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(buf, pkt)
			if n < len(pkt) {
				return n, io.ErrShortBuffer
			}
			return n, nil
		case <-notify:
			if timer != nil {
				timer.Stop()
			}
		case <-timerCh:
			return 0, osTimeoutErr()
		case <-c.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			select {
			case pkt := <-c.recvCh:
				n := copy(buf, pkt)
				return n, nil
			default:
				return 0, c.getReadErr()
			}
		}
	}
}

// WritePacket writes a raw IP packet to the CONNECT-IP tunnel.
func (c *IPTunnelConn) WritePacket(pkt []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	payload := AppendDatagramPayload(nil, 0, pkt)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if c.useDatagrams {
		if err := c.str.SendDatagram(payload); err == nil {
			return len(pkt), nil
		}
		if c.ctx.Err() != nil {
			return 0, net.ErrClosed
		}
	}
	if err := WriteCapsule(c.str, CapsuleTypeDatagram, payload); err != nil {
		return 0, err
	}
	return len(pkt), nil
}

// SendCapsule sends an arbitrary RFC 9484 capsule (e.g., ADDRESS_REQUEST) on the tunnel stream.
func (c *IPTunnelConn) SendCapsule(capsuleType uint64, payload []byte) error {
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}
	return WriteCapsule(c.str, capsuleType, payload)
}

// AssignedAddresses returns a snapshot of IP prefixes assigned by the server via ADDRESS_ASSIGN capsules.
func (c *IPTunnelConn) AssignedAddresses() []netip.Prefix {
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	out := make([]netip.Prefix, len(c.assigned))
	copy(out, c.assigned)
	return out
}

// AdvertisedRoutes returns a snapshot of IP routes advertised by the server via ROUTE_ADVERTISEMENT capsules.
func (c *IPTunnelConn) AdvertisedRoutes() []IPRoute {
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	out := make([]IPRoute, len(c.routes))
	copy(out, c.routes)
	return out
}

func (c *IPTunnelConn) Read(b []byte) (int, error)         { return c.ReadPacket(b) }
func (c *IPTunnelConn) Write(b []byte) (int, error)        { return c.WritePacket(b) }
func (c *IPTunnelConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *IPTunnelConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *IPTunnelConn) SetWriteDeadline(t time.Time) error { return c.str.SetWriteDeadline(t) }

func (c *IPTunnelConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *IPTunnelConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.deadlineNotify)
	c.deadlineNotify = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *IPTunnelConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.setReadErr(net.ErrClosed)
		c.cancel()
		c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		err = c.str.Close()
		c.wg.Wait()
	})
	return err
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func osTimeoutErr() error { return timeoutErr{} }
