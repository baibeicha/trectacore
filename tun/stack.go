package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/pipeline"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	defaultNICID           tcpip.NICID = 1
	defaultTCPMaxInFlight              = 1024
	defaultDialTimeout                 = 15 * time.Second
	defaultDNSQueryTimeout             = 5 * time.Second
	defaultUDPIdleTimeout              = 60 * time.Second
	maxUDPPacketSize                   = 65535
)

// Backend is the outbound dialer interface used by Stack to forward intercepted
// TCP streams and UDP datagrams.
type Backend interface {
	DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}

// StackConfig configures a gVisor-backed TUN network stack.
type StackConfig struct {
	LinkEndpoint stack.LinkEndpoint
	Backend      Backend
	FakeIP       *FakeIPPool
	DNSFallback  dns.Resolver
	Subject      pipeline.Subject
	DialTimeout  time.Duration
	UDPTimeout   time.Duration
}

// Stack wraps a gVisor netstack attached to a stack.LinkEndpoint, intercepting
// DNS queries via FakeIPPool and forwarding TCP/UDP traffic to Backend.
type Stack struct {
	netstack    *stack.Stack
	linkEP      stack.LinkEndpoint
	backend     Backend
	fakeIP      *FakeIPPool
	dnsFallback dns.Resolver
	subject     pipeline.Subject
	dialTimeout time.Duration
	udpTimeout  time.Duration

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

// NewStack initializes a gVisor Stack on cfg.LinkEndpoint.
func NewStack(cfg StackConfig) (*Stack, error) {
	if cfg.LinkEndpoint == nil {
		return nil, errors.New("tun: LinkEndpoint is required")
	}
	if cfg.Backend == nil {
		return nil, errors.New("tun: Backend is required")
	}

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	udpTimeout := cfg.UDPTimeout
	if udpTimeout <= 0 {
		udpTimeout = defaultUDPIdleTimeout
	}

	ns := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	if tcpipErr := ns.CreateNIC(defaultNICID, cfg.LinkEndpoint); tcpipErr != nil {
		ns.Close()
		return nil, fmt.Errorf("tun: create NIC: %v", tcpipErr)
	}
	if tcpipErr := ns.SetPromiscuousMode(defaultNICID, true); tcpipErr != nil {
		ns.Close()
		return nil, fmt.Errorf("tun: set promiscuous mode: %v", tcpipErr)
	}
	if tcpipErr := ns.SetSpoofing(defaultNICID, true); tcpipErr != nil {
		ns.Close()
		return nil, fmt.Errorf("tun: set spoofing: %v", tcpipErr)
	}

	ns.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: defaultNICID},
		{Destination: header.IPv6EmptySubnet, NIC: defaultNICID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	s := &Stack{
		netstack:    ns,
		linkEP:      cfg.LinkEndpoint,
		backend:     cfg.Backend,
		fakeIP:      cfg.FakeIP,
		dnsFallback: cfg.DNSFallback,
		subject:     cfg.Subject,
		dialTimeout: dialTimeout,
		udpTimeout:  udpTimeout,
		ctx:         ctx,
		cancel:      cancel,
	}

	tcpFwd := tcp.NewForwarder(ns, 0, defaultTCPMaxInFlight, s.handleTCP)
	ns.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(ns, s.handleUDP)
	ns.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return s, nil
}

// Close shuts down the stack and waits for active handlers to exit.
func (s *Stack) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.netstack.Close()
		s.netstack.Wait()
		s.wg.Wait()
	})
	return nil
}

// Shutdown is an alias for Close.
func (s *Stack) Shutdown() error {
	return s.Close()
}

func (s *Stack) handleTCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	if id.LocalPort == 53 && s.fakeIP != nil {
		var wq waiter.Queue
		ep, tcpipErr := req.CreateEndpoint(&wq)
		if tcpipErr != nil {
			req.Complete(true)
			return
		}
		req.Complete(false)
		conn := gonet.NewTCPConn(&wq, ep)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer conn.Close()
			s.handleDNSTCP(conn)
		}()
		return
	}

	host, _ := s.resolveHost(id.LocalAddress)
	targetAddr := net.JoinHostPort(host, strconv.Itoa(int(id.LocalPort)))

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()

		dialCtx, cancel := context.WithTimeout(s.ctx, s.dialTimeout)
		remoteConn, err := s.backend.DialTarget(dialCtx, s.subject, "tcp", targetAddr)
		cancel()
		if err != nil {
			req.Complete(true)
			return
		}

		var wq waiter.Queue
		ep, tcpipErr := req.CreateEndpoint(&wq)
		if tcpipErr != nil {
			req.Complete(true)
			remoteConn.Close()
			return
		}
		req.Complete(false)

		localConn := gonet.NewTCPConn(&wq, ep)
		relayBidirectional(s.ctx, localConn, remoteConn)
	}()
}

func (s *Stack) handleUDP(req *udp.ForwarderRequest) bool {
	id := req.ID()
	var wq waiter.Queue
	ep, tcpipErr := req.CreateEndpoint(&wq)
	if tcpipErr != nil {
		return false
	}
	localConn := gonet.NewUDPConn(&wq, ep)

	if id.LocalPort == 53 && s.fakeIP != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer localConn.Close()
			s.handleDNSUDP(localConn)
		}()
		return true
	}

	host, dstIP := s.resolveHost(id.LocalAddress)
	port := int(id.LocalPort)
	var targetAddr net.Addr
	if host != "" && host != dstIP.String() {
		targetAddr = udpDomainAddr(net.JoinHostPort(host, strconv.Itoa(port)))
	} else {
		targetAddr = &net.UDPAddr{IP: dstIP.AsSlice(), Port: port}
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer localConn.Close()
		s.relayUDP(localConn, targetAddr)
	}()
	return true
}

func (s *Stack) handleDNSUDP(conn *gonet.UDPConn) {
	buf := make([]byte, maxUDPPacketSize)
	for {
		if s.ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(defaultDNSQueryTimeout))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		qCtx, cancel := context.WithTimeout(s.ctx, defaultDNSQueryTimeout)
		resp, err := s.fakeIP.HandleDNSQuery(qCtx, buf[:n], s.dnsFallback)
		cancel()
		if err != nil || len(resp) == 0 {
			continue
		}
		_, _ = conn.Write(resp)
	}
}

func (s *Stack) handleDNSTCP(conn *gonet.TCPConn) {
	lenBuf := make([]byte, 2)
	for {
		if s.ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(defaultDNSQueryTimeout))
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf))
		if msgLen == 0 || msgLen > maxUDPPacketSize {
			return
		}
		query := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		qCtx, cancel := context.WithTimeout(s.ctx, defaultDNSQueryTimeout)
		resp, err := s.fakeIP.HandleDNSQuery(qCtx, query, s.dnsFallback)
		cancel()
		if err != nil || len(resp) == 0 {
			return
		}
		binary.BigEndian.PutUint16(lenBuf, uint16(len(resp)))
		if _, err := conn.Write(append(lenBuf, resp...)); err != nil {
			return
		}
	}
}

func (s *Stack) relayUDP(localConn *gonet.UDPConn, targetAddr net.Addr) {
	dialCtx, cancel := context.WithTimeout(s.ctx, s.dialTimeout)
	remoteConn, err := s.backend.DialPacket(dialCtx, s.subject)
	cancel()
	if err != nil {
		return
	}
	defer remoteConn.Close()

	done := make(chan struct{})
	var closeDone sync.Once
	stop := func() {
		closeDone.Do(func() { close(done) })
	}

	// Local -> Remote
	go func() {
		defer stop()
		buf := make([]byte, maxUDPPacketSize)
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-done:
				return
			default:
			}
			_ = localConn.SetReadDeadline(time.Now().Add(s.udpTimeout))
			n, err := localConn.Read(buf)
			if err != nil {
				return
			}
			if _, err := remoteConn.WriteTo(buf[:n], targetAddr); err != nil {
				return
			}
		}
	}()

	// Remote -> Local
	buf := make([]byte, maxUDPPacketSize)
	for {
		select {
		case <-s.ctx.Done():
			stop()
			return
		case <-done:
			return
		default:
		}
		_ = remoteConn.SetReadDeadline(time.Now().Add(s.udpTimeout))
		n, _, err := remoteConn.ReadFrom(buf)
		if err != nil {
			stop()
			return
		}
		if _, err := localConn.Write(buf[:n]); err != nil {
			stop()
			return
		}
	}
}

func (s *Stack) resolveHost(addr tcpip.Address) (string, netip.Addr) {
	ip := tcpipAddrToNetip(addr)
	if s.fakeIP != nil && ip.IsValid() {
		if domain, ok := s.fakeIP.LookupDomain(ip); ok {
			return domain, ip
		}
	}
	return ip.String(), ip
}

func tcpipAddrToNetip(addr tcpip.Address) netip.Addr {
	switch addr.Len() {
	case 4:
		return netip.AddrFrom4(addr.As4())
	case 16:
		return netip.AddrFrom16(addr.As16()).Unmap()
	default:
		return netip.Addr{}
	}
}

func relayBidirectional(ctx context.Context, a, b net.Conn) {
	defer a.Close()
	defer b.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if tc, ok := b.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if tc, ok := a.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	close(done)
}

type udpDomainAddr string

func (a udpDomainAddr) Network() string { return "udp" }
func (a udpDomainAddr) String() string  { return string(a) }
