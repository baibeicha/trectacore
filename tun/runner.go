package tun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/pipeline"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	defaultTUNName = "trecta0"
	defaultTUNMTU  = 1500
	defaultTUNAddr = "198.18.0.1/15"
	channelQueue   = 256
	tunReadOffset  = 16
)

// Config configures a TUN Runner.
type Config struct {
	Name          string
	MTU           int
	Addr          string
	DNS           string
	TUNFD         int
	ExcludeCIDRs  []string
	BypassDomains []string
	FakeIPPrefix  string
	DNSFallback   dns.Resolver
	Subject       pipeline.Subject
}

func (c Config) withDefaults() Config {
	if c.Name == "" {
		c.Name = defaultTUNName
	}
	if c.MTU <= 0 {
		c.MTU = defaultTUNMTU
	}
	if c.Addr == "" {
		c.Addr = defaultTUNAddr
	}
	return c
}

// Runner manages a WireGuard TUN device, OS route/address configuration,
// a FakeIPPool, and a gVisor Stack bridging packets to a Backend.
type Runner struct {
	cfg     Config
	backend Backend
	fromFD  bool

	mu        sync.Mutex
	dev       wgtun.Device
	ifname    string
	linkEP    *channel.Endpoint
	stack     *Stack
	fakeIP    *FakeIPPool
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	started   bool
	closed    bool
	closeOnce sync.Once
	loopErr   error
}

// NewRunner creates a new TUN Runner. Call Start to open the TUN device and begin forwarding.
func NewRunner(cfg Config, backend Backend) (*Runner, error) {
	if backend == nil {
		return nil, errors.New("tun: Backend is required")
	}
	cfg = cfg.withDefaults()
	return &Runner{
		cfg:     cfg,
		backend: backend,
	}, nil
}

// NewRunnerFromFD creates a TUN Runner wrapping an existing TUN file descriptor
// (e.g., from Android VpnService.Builder.establish().detachFd()).
// OS device/route/DNS configuration and cleanup are skipped when using an external FD.
func NewRunnerFromFD(fd int, cfg Config, backend Backend) (*Runner, error) {
	if backend == nil {
		return nil, errors.New("tun: Backend is required")
	}
	if fd < 0 {
		return nil, fmt.Errorf("tun: invalid file descriptor %d", fd)
	}
	if err := checkTUNFDSupported(); err != nil {
		return nil, err
	}
	cfg = cfg.withDefaults()
	cfg.TUNFD = fd
	return &Runner{
		cfg:     cfg,
		backend: backend,
		fromFD:  true,
	}, nil
}

// Start opens the TUN device, configures OS addresses/routes, and starts the gVisor packet bridge.
func (r *Runner) Start(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return errors.New("tun: runner is closed")
	}
	if r.started {
		return errors.New("tun: runner already started")
	}

	ifacePrefix, dnsIP, err := resolveTUNAddresses(r.cfg)
	if err != nil {
		return err
	}
	cfgCopy := r.cfg
	cfgCopy.Addr = ifacePrefix.String()
	cfgCopy.DNS = dnsIP.String()

	var fakePrefix netip.Prefix
	if cfgCopy.FakeIPPrefix != "" {
		p, err := netip.ParsePrefix(cfgCopy.FakeIPPrefix)
		if err != nil {
			return fmt.Errorf("tun: parse FakeIPPrefix: %w", err)
		}
		fakePrefix = p
	}
	var reserved []netip.Addr
	if dnsIP.IsValid() {
		reserved = append(reserved, dnsIP)
	}
	fakeIP, err := NewFakeIPPool(FakeIPConfig{
		Prefix:        fakePrefix,
		BypassDomains: cfgCopy.BypassDomains,
		Reserved:      reserved,
	})
	if err != nil {
		return err
	}

	var dev wgtun.Device
	if r.fromFD {
		dev, err = createTUNFromFD(cfgCopy.TUNFD, cfgCopy.MTU)
		if err != nil {
			return err
		}
	} else {
		if _, err := ensureWintun(ctx); err != nil {
			return err
		}
		dev, err = wgtun.CreateTUN(cfgCopy.Name, cfgCopy.MTU)
		if err != nil {
			return fmt.Errorf("tun: create TUN %q: %w", cfgCopy.Name, err)
		}
	}

	ifname, err := dev.Name()
	if err != nil {
		ifname = cfgCopy.Name
	}

	if !r.fromFD {
		if err := configureDevice(ifname, cfgCopy); err != nil {
			_ = dev.Close()
			return err
		}
	}

	linkEP := channel.New(channelQueue, uint32(cfgCopy.MTU), "")
	st, err := NewStack(StackConfig{
		LinkEndpoint: linkEP,
		Backend:      r.backend,
		FakeIP:       fakeIP,
		DNSFallback:  cfgCopy.DNSFallback,
		Subject:      cfgCopy.Subject,
		SelfPID:      uint32(os.Getpid()),
	})
	if err != nil {
		if !r.fromFD {
			cleanupDevice(ifname, cfgCopy)
		}
		linkEP.Close()
		_ = dev.Close()
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	r.cfg = cfgCopy
	r.dev = dev
	r.ifname = ifname
	r.linkEP = linkEP
	r.stack = st
	r.fakeIP = fakeIP
	r.cancel = cancel
	r.started = true

	r.wg.Add(2)
	go r.readLoop(runCtx)
	go r.writeLoop(runCtx)

	return nil
}

func resolveTUNAddresses(cfg Config) (netip.Prefix, netip.Addr, error) {
	prefix, err := netip.ParsePrefix(cfg.Addr)
	if err != nil {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("tun: parse Addr %q: %w", cfg.Addr, err)
	}
	if cfg.DNS != "" {
		dnsIP, err := netip.ParseAddr(cfg.DNS)
		if err != nil {
			return netip.Prefix{}, netip.Addr{}, fmt.Errorf("tun: parse DNS %q: %w", cfg.DNS, err)
		}
		return prefix, dnsIP.Unmap(), nil
	}
	// Choose a virtual DNS IP inside the TUN subnet that is distinct from the
	// local adapter IP so Windows forwards DNS UDP/53 packets into Wintun
	// instead of terminating them on local loopback.
	dnsIP := prefix.Addr().Next()
	if !prefix.Contains(dnsIP) {
		dnsIP = prefix.Addr().Prev()
	}
	if !prefix.Contains(dnsIP) || dnsIP == prefix.Addr() {
		dnsIP = prefix.Addr()
	}
	return prefix, dnsIP.Unmap(), nil
}

// Close shuts down the TUN device, gVisor stack, and cleans up OS routes.
func (r *Runner) Close() error {
	var closeErr error
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		cancel := r.cancel
		dev := r.dev
		linkEP := r.linkEP
		st := r.stack
		ifname := r.ifname
		started := r.started
		r.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if dev != nil {
			if err := dev.Close(); err != nil {
				closeErr = err
			}
		}
		if linkEP != nil {
			linkEP.Close()
		}
		if st != nil {
			_ = st.Close()
		}
		r.wg.Wait()
		if started && !r.fromFD {
			cleanupDevice(ifname, r.cfg)
		}
	})
	return closeErr
}

func (r *Runner) readLoop(ctx context.Context) {
	defer r.wg.Done()

	batch := r.dev.BatchSize()
	if batch <= 0 {
		batch = 1
	}
	bufSize := r.cfg.MTU + tunReadOffset + 64
	bufs := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, bufSize)
	}

	for {
		if ctx.Err() != nil {
			return
		}
		n, err := r.dev.Read(bufs, sizes, tunReadOffset)
		if err != nil {
			r.loopStopped("read", err)
			return
		}
		for i := 0; i < n; i++ {
			sz := sizes[i]
			if sz <= 0 {
				continue
			}
			pkt := bufs[i][tunReadOffset : tunReadOffset+sz]
			var proto tcpip.NetworkProtocolNumber
			switch pkt[0] >> 4 {
			case 4:
				proto = ipv4.ProtocolNumber
			case 6:
				proto = ipv6.ProtocolNumber
			default:
				continue
			}
			// Copy packet bytes because bufs[i] is reused on the next Read.
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(cp),
			})
			r.linkEP.InjectInbound(proto, pb)
			pb.DecRef()
		}
	}
}

func (r *Runner) writeLoop(ctx context.Context) {
	defer r.wg.Done()

	buf := make([][]byte, 1)
	var pktBuf []byte
	for {
		pb := r.linkEP.ReadContext(ctx)
		if pb == nil {
			r.loopStopped("write", errors.New("link stopped"))
			return
		}
		view := pb.ToView()
		pb.DecRef()

		raw := view.AsSlice()
		need := tunReadOffset + len(raw)
		if cap(pktBuf) < need {
			pktBuf = make([]byte, need)
		} else {
			pktBuf = pktBuf[:need]
		}
		copy(pktBuf[tunReadOffset:], raw)
		view.Release()

		buf[0] = pktBuf
		if _, err := r.dev.Write(buf, tunReadOffset); err != nil {
			r.loopStopped("write", err)
			return
		}
	}
}

func (r *Runner) loopStopped(worker string, cause error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed && r.loopErr == nil {
		r.loopErr = fmt.Errorf("tun: %s loop stopped: %w", worker, cause)
	}
}

// Err returns the first unexpected device failure, if any.
func (r *Runner) Err() error { r.mu.Lock(); defer r.mu.Unlock(); return r.loopErr }
