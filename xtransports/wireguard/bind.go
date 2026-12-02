package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
)

type controlledEndpoint struct {
	addr netip.AddrPort
}

func (e *controlledEndpoint) ClearSrc()           {}
func (e *controlledEndpoint) SrcToString() string { return "" }
func (e *controlledEndpoint) DstToString() string { return e.addr.String() }
func (e *controlledEndpoint) DstToBytes() []byte {
	b, _ := e.addr.MarshalBinary()
	return b
}
func (e *controlledEndpoint) DstIP() netip.Addr { return e.addr.Addr() }
func (e *controlledEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// controlledBind implements conn.Bind using net.ListenConfig{Control: ...}
// so WireGuard's outer UDP socket honors Spec.PacketControl / Spec.Control
// (anti-loop / SO_MARK / interface binding).
type controlledBind struct {
	control func(network, address string, c syscall.RawConn) error

	mu     sync.Mutex
	pc     net.PacketConn
	closed bool
}

func newControlledBind(control func(network, address string, c syscall.RawConn) error) *controlledBind {
	return &controlledBind{control: control}
}

func (b *controlledBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pc != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	lc := net.ListenConfig{Control: b.control}
	pc, err := lc.ListenPacket(context.Background(), "udp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, 0, err
	}

	b.pc = pc
	b.closed = false

	actualPort := port
	if udpAddr, ok := pc.LocalAddr().(*net.UDPAddr); ok {
		actualPort = uint16(udpAddr.Port)
	}

	recvFn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, addr, err := pc.ReadFrom(packets[0])
		if err != nil {
			b.mu.Lock()
			isClosed := b.closed
			b.mu.Unlock()
			if isClosed || errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			return 0, err
		}

		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			return 0, fmt.Errorf("wireguard: unexpected remote addr type %T", addr)
		}
		ap := udpAddr.AddrPort()
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		sizes[0] = n
		eps[0] = &controlledEndpoint{addr: ap}
		return 1, nil
	}

	return []conn.ReceiveFunc{recvFn}, actualPort, nil
}

func (b *controlledBind) Close() error {
	b.mu.Lock()
	pc := b.pc
	b.pc = nil
	b.closed = true
	b.mu.Unlock()

	if pc != nil {
		return pc.Close()
	}
	return nil
}

func (b *controlledBind) SetMark(_ uint32) error {
	// Anti-loop mark/control is applied via the ListenConfig.Control callback.
	return nil
}

func (b *controlledBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	pc := b.pc
	b.mu.Unlock()

	if pc == nil {
		return net.ErrClosed
	}

	cep, ok := ep.(*controlledEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}

	dst := net.UDPAddrFromAddrPort(cep.addr)
	for _, buf := range bufs {
		if _, err := pc.WriteTo(buf, dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *controlledBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		udpAddr, rErr := net.ResolveUDPAddr("udp", s)
		if rErr != nil {
			return nil, fmt.Errorf("wireguard: parse endpoint %q: %w", s, err)
		}
		ap = udpAddr.AddrPort()
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	return &controlledEndpoint{addr: ap}, nil
}

func (b *controlledBind) BatchSize() int {
	return 1
}
