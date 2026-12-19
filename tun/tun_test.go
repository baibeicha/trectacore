package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/pipeline"
	"github.com/baibeicha/trectacore/pool"
	"github.com/baibeicha/trectacore/process"
	"github.com/baibeicha/trectacore/transport"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type stubResolver struct {
	mu      sync.Mutex
	records map[string][]netip.Addr
	calls   []string
}

func (r *stubResolver) LookupIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, network+":"+host)
	addrs, ok := r.records[host]
	if !ok {
		return nil, dns.ErrNameNotFound
	}
	return addrs, nil
}

type mockBackend struct {
	mu          sync.Mutex
	dialedAddrs []string
	dialTarget  func(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error)
	dialPacket  func(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error)
}

func (b *mockBackend) DialTarget(ctx context.Context, subj pipeline.Subject, network, addr string) (net.Conn, error) {
	b.mu.Lock()
	b.dialedAddrs = append(b.dialedAddrs, addr)
	b.mu.Unlock()
	if b.dialTarget != nil {
		return b.dialTarget(ctx, subj, network, addr)
	}
	return nil, errors.New("dialTarget not configured")
}

func (b *mockBackend) DialPacket(ctx context.Context, subj pipeline.Subject) (net.PacketConn, error) {
	if b.dialPacket != nil {
		return b.dialPacket(ctx, subj)
	}
	return nil, errors.New("dialPacket not configured")
}

func buildTestDNSQuery(id uint16, domain string, qtype uint16) []byte {
	var buf []byte
	buf = binary.BigEndian.AppendUint16(buf, id)
	buf = binary.BigEndian.AppendUint16(buf, 0x0100) // RD=1
	buf = binary.BigEndian.AppendUint16(buf, 1)      // QDCOUNT=1
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, 0)

	for _, label := range bytes.Split([]byte(domain), []byte(".")) {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, dnsClassIN)
	return buf
}

func parseTestDNSFirstA(resp []byte) (uint16, uint16, netip.Addr, error) {
	if len(resp) < dnsHeaderLen {
		return 0, 0, netip.Addr{}, errors.New("short dns response")
	}
	id := binary.BigEndian.Uint16(resp[0:2])
	flags := binary.BigEndian.Uint16(resp[2:4])
	ancount := binary.BigEndian.Uint16(resp[6:8])
	rcode := flags & 0x000F
	if ancount == 0 {
		return id, rcode, netip.Addr{}, nil
	}
	if len(resp) < 4 {
		return id, rcode, netip.Addr{}, errors.New("short answer")
	}
	var b4 [4]byte
	copy(b4[:], resp[len(resp)-4:])
	return id, rcode, netip.AddrFrom4(b4), nil
}

func TestFakeIPPoolAllocationAndLRU(t *testing.T) {
	// /29 has 8 addresses: .0 (net), .1 (gw), .2..6 (5 usable), .7 (broadcast).
	pool, err := NewFakeIPPool(FakeIPConfig{
		Prefix:   netip.MustParsePrefix("198.18.0.0/29"),
		Capacity: 2,
	})
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}

	ip1, err := pool.Allocate("Example.COM.")
	if err != nil {
		t.Fatalf("Allocate example.com: %v", err)
	}
	if !pool.Contains(ip1) {
		t.Fatalf("expected pool to contain %v", ip1)
	}
	if dom, ok := pool.LookupDomain(ip1); !ok || dom != "example.com" {
		t.Fatalf("LookupDomain(%v) = (%q, %v), want (example.com, true)", ip1, dom, ok)
	}

	// Re-allocating the same domain returns the same IP.
	ip1Again, err := pool.Allocate("example.com")
	if err != nil || ip1Again != ip1 {
		t.Fatalf("re-allocate = (%v, %v), want %v", ip1Again, err, ip1)
	}

	ip2, err := pool.Allocate("two.example")
	if err != nil {
		t.Fatalf("Allocate two.example: %v", err)
	}
	if ip2 == ip1 {
		t.Fatalf("expected distinct IP for two.example, got %v", ip2)
	}

	// Touch ip1 so ip2 becomes LRU.
	if _, ok := pool.LookupDomain(ip1); !ok {
		t.Fatalf("expected LookupDomain(ip1) to succeed")
	}

	if _, err := pool.Allocate("three.example"); err == nil {
		t.Fatal("reused live binding")
	}
	now := time.Now().Add(2 * time.Minute)
	pool.now = func() time.Time { return now }
	ip3, err := pool.Allocate("three.example")
	if err != nil {
		t.Fatalf("Allocate three.example: %v", err)
	}
	if ip3 != ip2 {
		t.Fatalf("expected evicted IP %v to be reused, got %v", ip2, ip3)
	}
	if dom, ok := pool.LookupDomain(ip3); !ok || dom != "three.example" {
		t.Fatalf("LookupDomain(%v) = (%q, %v), want (three.example, true)", ip3, dom, ok)
	}
	if _, ok := pool.LookupDomain(ip1); !ok {
		t.Fatalf("expected example.com to remain cached")
	}
}

func TestFakeIPPoolDNSQueryAndBypass(t *testing.T) {
	pool, err := NewFakeIPPool(FakeIPConfig{
		Prefix:        netip.MustParsePrefix("198.18.0.0/15"),
		BypassDomains: []string{"internal.corp"},
	})
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}

	fallback := &stubResolver{
		records: map[string][]netip.Addr{
			"api.internal.corp": {netip.MustParseAddr("10.20.30.40")},
		},
	}

	// 1. Non-bypassed domain gets a Fake-IP A record.
	q1 := buildTestDNSQuery(0x1234, "app.example.org", dnsTypeA)
	r1, err := pool.HandleDNSQuery(context.Background(), q1, fallback)
	if err != nil {
		t.Fatalf("HandleDNSQuery non-bypassed: %v", err)
	}
	id, rcode, ip, err := parseTestDNSFirstA(r1)
	if err != nil || id != 0x1234 || rcode != dnsRcodeNoError || !pool.Contains(ip) {
		t.Fatalf("unexpected DNS response: id=%#x rcode=%d ip=%v err=%v", id, rcode, ip, err)
	}
	if dom, ok := pool.LookupDomain(ip); !ok || dom != "app.example.org" {
		t.Fatalf("LookupDomain(%v) = (%q, %v), want app.example.org", ip, dom, ok)
	}

	// 2. Non-bypassed AAAA query returns NOERROR with 0 answers (NODATA).
	qAAAA := buildTestDNSQuery(0x1235, "app.example.org", dnsTypeAAAA)
	rAAAA, err := pool.HandleDNSQuery(context.Background(), qAAAA, fallback)
	if err != nil {
		t.Fatalf("HandleDNSQuery AAAA: %v", err)
	}
	_, rcodeAAAA, ipAAAA, err := parseTestDNSFirstA(rAAAA)
	if err != nil || rcodeAAAA != dnsRcodeNoError || ipAAAA.IsValid() {
		t.Fatalf("unexpected AAAA response: rcode=%d ip=%v err=%v", rcodeAAAA, ipAAAA, err)
	}

	// 3. Bypassed domain forwards to fallback resolver.
	q2 := buildTestDNSQuery(0x5678, "api.internal.corp", dnsTypeA)
	r2, err := pool.HandleDNSQuery(context.Background(), q2, fallback)
	if err != nil {
		t.Fatalf("HandleDNSQuery bypassed: %v", err)
	}
	id2, rcode2, ip2, err := parseTestDNSFirstA(r2)
	if err != nil || id2 != 0x5678 || rcode2 != dnsRcodeNoError || ip2 != netip.MustParseAddr("10.20.30.40") {
		t.Fatalf("unexpected bypassed DNS response: id=%#x rcode=%d ip=%v err=%v", id2, rcode2, ip2, err)
	}
	if len(fallback.calls) != 1 || fallback.calls[0] != "ip4:api.internal.corp" {
		t.Fatalf("expected 1 fallback call, got %v", fallback.calls)
	}
}

func buildRawIPv4UDPPacket(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	pkt := make([]byte, totalLen)

	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(udp.ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(srcIP.As4()),
		DstAddr:     tcpip.AddrFrom4(dstIP.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	u := header.UDP(pkt[header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(pkt[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)

	xsum := header.PseudoHeaderChecksum(udp.ProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(header.UDPMinimumSize+len(payload)))
	xsum = checksum.Checksum(pkt[header.IPv4MinimumSize:], xsum)
	u.SetChecksum(^xsum)
	return pkt
}

func TestStackDNSAndTCPFakeIPRelay(t *testing.T) {
	pool, err := NewFakeIPPool(FakeIPConfig{
		Prefix: netip.MustParsePrefix("198.18.0.0/15"),
	})
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}

	backend := &mockBackend{
		dialTarget: func(ctx context.Context, _ pipeline.Subject, network, addr string) (net.Conn, error) {
			if proc, ok := pipeline.ProcessFromContext(ctx); !ok || proc.PID != 12 {
				t.Error("missing TCP process", proc)
			}
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				buf := make([]byte, 1024)
				n, err := c2.Read(buf)
				if err != nil {
					return
				}
				_, _ = c2.Write(append([]byte("echo:"), buf[:n]...))
			}()
			return c1, nil
		},
	}

	ep := channel.New(256, 1500, "")
	defer ep.Close()

	st, err := NewStack(StackConfig{
		LinkEndpoint: ep,
		Backend:      backend,
		FakeIP:       pool,
		Subject:      pipeline.Subject{ID: "tun-test"}, ProcessLookup: reviewProcess,
	})
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}
	defer st.Close()

	// Step 1: Inject a raw IPv4+UDP DNS query packet to 198.18.0.1:53.
	clientIP := netip.MustParseAddr("198.18.0.10")
	dnsIP := netip.MustParseAddr("198.18.0.1")
	dnsQuery := buildTestDNSQuery(0xABCD, "hello.trecta.test", dnsTypeA)
	rawDNS := buildRawIPv4UDPPacket(clientIP, dnsIP, 54321, 53, dnsQuery)

	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(rawDNS),
	})
	ep.InjectInbound(ipv4.ProtocolNumber, pb)
	pb.DecRef()

	readCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	outPB := ep.ReadContext(readCtx)
	if outPB == nil {
		t.Fatalf("timed out waiting for DNS UDP response packet")
	}
	view := outPB.ToView()
	outBytes := append([]byte(nil), view.AsSlice()...)
	view.Release()
	outPB.DecRef()

	if len(outBytes) < header.IPv4MinimumSize+header.UDPMinimumSize+dnsHeaderLen {
		t.Fatalf("DNS response packet too short: %d", len(outBytes))
	}
	dnsRespPayload := outBytes[header.IPv4MinimumSize+header.UDPMinimumSize:]
	id, rcode, fakeIP, err := parseTestDNSFirstA(dnsRespPayload)
	if err != nil || id != 0xABCD || rcode != dnsRcodeNoError || !pool.Contains(fakeIP) {
		t.Fatalf("invalid DNS response from stack: id=%#x rcode=%d ip=%v err=%v", id, rcode, fakeIP, err)
	}

	// Step 2: Bridge a client gVisor stack over channel.Endpoint to send IPv4+TCP SYN/stream to fakeIP:8080.
	clientEP := channel.New(256, 1500, "")
	defer clientEP.Close()

	clientStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	defer func() {
		clientStack.Close()
		clientStack.Wait()
	}()
	if tcpipErr := clientStack.CreateNIC(1, clientEP); tcpipErr != nil {
		t.Fatalf("client CreateNIC: %v", tcpipErr)
	}
	if tcpipErr := clientStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(clientIP.As4()).WithPrefix(),
	}, stack.AddressProperties{}); tcpipErr != nil {
		t.Fatalf("client AddProtocolAddress: %v", tcpipErr)
	}
	clientStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
	})

	bridgeCtx, bridgeCancel := context.WithCancel(context.Background())
	defer bridgeCancel()
	go func() {
		for {
			p := clientEP.ReadContext(bridgeCtx)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			cp := append([]byte(nil), v.AsSlice()...)
			v.Release()
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(cp)})
			ep.InjectInbound(ipv4.ProtocolNumber, in)
			in.DecRef()
		}
	}()
	go func() {
		for {
			p := ep.ReadContext(bridgeCtx)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			cp := append([]byte(nil), v.AsSlice()...)
			v.Release()
			in := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(cp)})
			clientEP.InjectInbound(ipv4.ProtocolNumber, in)
			in.DecRef()
		}
	}()

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer dialCancel()
	conn, err := gonet.DialContextTCP(dialCtx, clientStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(fakeIP.As4()),
		Port: 8080,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialContextTCP to FakeIP %v: %v", fakeIP, err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}
	reply := make([]byte, 32)
	n, err := io.ReadAtLeast(conn, reply, len("echo:ping"))
	if err != nil {
		t.Fatalf("conn.Read: %v", err)
	}
	if string(reply[:n]) != "echo:ping" {
		t.Fatalf("got %q, want %q", string(reply[:n]), "echo:ping")
	}

	backend.mu.Lock()
	dialed := append([]string(nil), backend.dialedAddrs...)
	backend.mu.Unlock()
	if len(dialed) != 1 || dialed[0] != "hello.trecta.test:8080" {
		t.Fatalf("Backend.DialTarget got %v, want [hello.trecta.test:8080]", dialed)
	}
}

func TestFakeIPReservedAndResolveTUNAddresses(t *testing.T) {
	prefix, dnsIP, err := resolveTUNAddresses(Config{}.withDefaults())
	if err != nil {
		t.Fatalf("resolveTUNAddresses: %v", err)
	}
	if prefix.Addr() != netip.MustParseAddr("198.18.0.1") {
		t.Fatalf("iface addr = %v, want 198.18.0.1", prefix.Addr())
	}
	if dnsIP != netip.MustParseAddr("198.18.0.2") {
		t.Fatalf("dnsIP = %v, want 198.18.0.2 (distinct from adapter IP)", dnsIP)
	}

	pool, err := NewFakeIPPool(FakeIPConfig{
		Prefix:   prefix,
		Reserved: []netip.Addr{dnsIP},
	})
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}
	allocated, err := pool.Allocate("example.org")
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if allocated == dnsIP || allocated == prefix.Addr() {
		t.Fatalf("allocated IP %v must not collide with adapter (%v) or DNS (%v)", allocated, prefix.Addr(), dnsIP)
	}
}

func TestStackDropsNonRoutableAndHonorsTargetPacketErrors(t *testing.T) {
	if !isNonRoutableDst(netip.MustParseAddr("224.0.0.251")) {
		t.Fatal("expected mDNS multicast to be filtered")
	}
	if !isNonRoutableDst(netip.MustParseAddr("255.255.255.255")) {
		t.Fatal("expected broadcast to be filtered")
	}
	if !isNonRoutableDst(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("expected loopback to be filtered")
	}
	if isNonRoutableDst(netip.MustParseAddr("198.18.0.6")) {
		t.Fatal("did not expect Fake-IP to be treated as non-routable")
	}

	ep := channel.New(32, 1500, "")
	defer ep.Close()
	called := make(chan string, 1)
	tb := &targetMockBackend{
		mockBackend: &mockBackend{},
		onPacket: func(addr string) (net.PacketConn, error) {
			called <- addr
			return nil, errors.New("udp unsupported")
		},
	}
	fip, _ := NewFakeIPPool(FakeIPConfig{Prefix: netip.MustParsePrefix("198.18.0.0/15")})
	fakeIP, _ := fip.Allocate("quic.trecta.test")

	st, err := NewStack(StackConfig{
		LinkEndpoint: ep,
		Backend:      tb,
		FakeIP:       fip,
		UDPTimeout:   100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Inject multicast UDP packet (224.0.0.251:5353) -> must be dropped without hitting Backend.
	mcast := buildUDPIPv4Packet(netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("224.0.0.251"), 5555, 5353, []byte("mdns"))
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(mcast)})
	ep.InjectInbound(ipv4.ProtocolNumber, pb)
	pb.DecRef()

	// Inject QUIC packet to Fake-IP -> should hit DialTargetPacket with resolved domain, fail immediately, and decrement udpActive.
	quic := buildUDPIPv4Packet(netip.MustParseAddr("198.18.0.1"), fakeIP, 5556, 443, []byte("quic"))
	pb2 := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(quic)})
	ep.InjectInbound(ipv4.ProtocolNumber, pb2)
	pb2.DecRef()

	select {
	case addr := <-called:
		if addr != "quic.trecta.test:443" {
			t.Fatalf("DialTargetPacket got %q, want quic.trecta.test:443", addr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DialTargetPacket")
	}

	deadline := time.Now().Add(2 * time.Second)
	for st.udpActive.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st.udpActive.Load() != 0 {
		t.Fatalf("expected udpActive=0 after error exit, got %d", st.udpActive.Load())
	}
}

type targetMockBackend struct {
	*mockBackend
	onPacket func(addr string) (net.PacketConn, error)
}

func (t *targetMockBackend) DialTargetPacket(_ context.Context, _ pipeline.Subject, addr string) (net.PacketConn, error) {
	return t.onPacket(addr)
}

func buildUDPIPv4Packet(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	pkt := make([]byte, totalLen)
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(udp.ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	u := header.UDP(pkt[header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(pkt[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(udp.ProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(header.UDPMinimumSize+len(payload)))
	xsum = checksum.Checksum(pkt[header.IPv4MinimumSize:], xsum)
	u.SetChecksum(^xsum)
	return pkt
}

func TestNewRunnerFromFDValidationAndCloseSafety(t *testing.T) {
	if _, err := NewRunnerFromFD(10, Config{}, nil); err == nil {
		t.Fatal("expected error when backend is nil")
	}
	if _, err := NewRunnerFromFD(-1, Config{}, &mockBackend{}); err == nil {
		t.Fatal("expected error for negative fd")
	}

	r, err := NewRunnerFromFD(10, Config{MTU: 1420}, &mockBackend{})
	if runtime.GOOS == "windows" {
		if err == nil {
			t.Fatal("expected unsupported error on Windows for fd >= 0")
		}
		return
	}
	if err != nil {
		t.Fatalf("NewRunnerFromFD: %v", err)
	}
	if !r.fromFD {
		t.Fatal("expected fromFD=true")
	}
	if r.cfg.TUNFD != 10 {
		t.Fatalf("expected TUNFD=10, got %d", r.cfg.TUNFD)
	}
	if r.cfg.MTU != 1420 {
		t.Fatalf("expected MTU=1420, got %d", r.cfg.MTU)
	}

	// Concurrent Close calls must be race-free and idempotent.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
	}
	wg.Wait()

	if err := r.Start(context.Background()); err == nil {
		t.Fatal("expected Start after Close to fail")
	}
}

func reviewProcess(netip.AddrPort, netip.AddrPort, string) (process.Info, bool) {
	return process.Info{Name: "example.exe", PID: 12}, true
}

type reviewUDPBackend struct {
	*mockBackend
	dial transport.PacketDialer
}

func (b reviewUDPBackend) DialTargetPacket(ctx context.Context, _ pipeline.Subject, addr string) (net.PacketConn, error) {
	if proc, ok := pipeline.ProcessFromContext(ctx); !ok || proc.PID != 12 {
		return nil, errors.New("missing UDP process")
	}
	return b.dial.DialPacket(ctx, addr)
}

func TestFakeIPLoopbackRoundtrip(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	direct, err := transport.NewDirectDialer(transport.Spec{Resolver: &stubResolver{records: map[string][]netip.Addr{"demo.invalid": {netip.MustParseAddr("127.0.0.1")}}}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := pool.New([]pool.MemberSpec{{Name: "d", Dialer: direct}}, pool.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fake, err := NewFakeIPPool(FakeIPConfig{Prefix: netip.MustParsePrefix("198.18.0.0/15")})
	if err != nil {
		t.Fatal(err)
	}
	dst, err := fake.Allocate("demo.invalid")
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range []transport.PacketDialer{direct, p} {
		ep := channel.New(16, 1500, "")
		defer ep.Close()
		st, err := NewStack(StackConfig{LinkEndpoint: ep, Backend: reviewUDPBackend{&mockBackend{}, d}, FakeIP: fake, ProcessLookup: reviewProcess, UDPTimeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		raw := buildRawIPv4UDPPacket(netip.MustParseAddr("198.18.0.11"), dst, uint16(51000+i), uint16(peer.LocalAddr().(*net.UDPAddr).Port), []byte("ping"))
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
		ep.InjectInbound(ipv4.ProtocolNumber, pb)
		pb.DecRef()
		peer.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		n, src, err := peer.ReadFromUDP(buf)
		if err != nil || string(buf[:n]) != "ping" {
			t.Fatal(i, err)
		}
		if _, err = peer.WriteToUDP([]byte("pong"), src); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		out := ep.ReadContext(ctx)
		cancel()
		if out == nil {
			t.Fatal("missing reply")
		}
		view := out.ToView()
		ok := bytes.HasSuffix(view.AsSlice(), []byte("pong"))
		view.Release()
		out.DecRef()
		if !ok {
			t.Fatal("wrong response")
		}
	}
}
