// Package wireguard implements a userspace WireGuard outbound transport
// backed by wireguard-go's netstack TUN and gVisor TCP/IP stack.
package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/baibeicha/trectacore/dns"
	"github.com/baibeicha/trectacore/transport"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	defaultMTU = 1420
	keySize    = 32
)

// Register registers the WireGuard outbound transport under "wireguard" and "wg".
func Register(reg *transport.Registry) {
	if reg == nil {
		return
	}
	factory := func(spec transport.Spec) (transport.Dialer, error) {
		return New(spec)
	}
	reg.Register("wireguard", factory)
	reg.Register("wg", factory)
}

// Config configures a userspace WireGuard outbound Dialer.
type Config struct {
	PrivateKey    string
	PublicKey     string
	PreSharedKey  string
	Endpoint      string
	LocalIPs      []string
	DNSServers    []string
	AllowedIPs    []string
	MTU           int
	KeepAlive     time.Duration
	FWMark        uint32
	Control       func(network, address string, c syscall.RawConn) error
	PacketControl func(network, address string, c syscall.RawConn) error
	Resolver      dns.Resolver
}

// Dialer is a userspace WireGuard outbound implementing transport.Dialer,
// transport.PacketDialer, and io.Closer.
type Dialer struct {
	tnet       *netstack.Net
	tunDev     tun.Device
	dev        *device.Device
	bind       conn.Bind
	localAddrs []netip.Addr

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

// New constructs and starts a userspace WireGuard Dialer from spec.
func New(spec transport.Spec) (*Dialer, error) {
	cfg := Config{
		PrivateKey:    spec.PrivateKey,
		PublicKey:     spec.PublicKey,
		PreSharedKey:  spec.PreSharedKey,
		Endpoint:      strings.TrimSpace(spec.Endpoint),
		LocalIPs:      spec.LocalIPs,
		DNSServers:    spec.DNSServers,
		MTU:           spec.MTU,
		KeepAlive:     spec.KeepAlive,
		Control:       spec.Control,
		PacketControl: spec.PacketControl,
		Resolver:      spec.Resolver,
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = strings.TrimSpace(spec.Addr)
	}
	if spec.Options != nil {
		if raw, ok := spec.Options["allowed_ips"]; ok {
			switch v := raw.(type) {
			case []string:
				cfg.AllowedIPs = v
			case string:
				for _, part := range strings.Split(v, ",") {
					if p := strings.TrimSpace(part); p != "" {
						cfg.AllowedIPs = append(cfg.AllowedIPs, p)
					}
				}
			}
		}
		if raw, ok := spec.Options["fwmark"]; ok {
			switch v := raw.(type) {
			case int:
				if v > 0 {
					cfg.FWMark = uint32(v)
				}
			case uint32:
				cfg.FWMark = v
			}
		}
	}
	return NewFromConfig(cfg)
}

// NewFromConfig constructs and starts a userspace WireGuard Dialer from cfg.
func NewFromConfig(cfg Config) (*Dialer, error) {
	privHex, err := NormalizeKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("wireguard: invalid private key: %w", err)
	}
	pubHex, err := NormalizeKey(cfg.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("wireguard: invalid peer public key: %w", err)
	}
	var pskHex string
	if strings.TrimSpace(cfg.PreSharedKey) != "" {
		pskHex, err = NormalizeKey(cfg.PreSharedKey)
		if err != nil {
			return nil, fmt.Errorf("wireguard: invalid preshared key: %w", err)
		}
	}

	localAddrs, err := parseLocalAddrs(cfg.LocalIPs)
	if err != nil {
		return nil, err
	}
	dnsAddrs, err := parseDNSAddrs(cfg.DNSServers)
	if err != nil {
		return nil, err
	}

	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = defaultMTU
	}

	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint != "" {
		endpoint, err = resolveEndpoint(context.Background(), endpoint, cfg.Resolver)
		if err != nil {
			return nil, err
		}
	}

	uapi, err := BuildUAPI(UAPIConfig{
		PrivateKeyHex:   privHex,
		PublicKeyHex:    pubHex,
		PreSharedKeyHex: pskHex,
		Endpoint:        endpoint,
		AllowedIPs:      cfg.AllowedIPs,
		KeepAlive:       cfg.KeepAlive,
		FWMark:          cfg.FWMark,
	})
	if err != nil {
		return nil, err
	}

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, mtu)
	if err != nil {
		return nil, fmt.Errorf("wireguard: create netstack tun: %w", err)
	}

	control := cfg.PacketControl
	if control == nil {
		control = cfg.Control
	}
	var wgBind conn.Bind
	if control != nil {
		wgBind = newControlledBind(control)
	} else {
		wgBind = conn.NewDefaultBind()
	}

	dev := device.NewDevice(tunDev, wgBind, device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard: apply UAPI config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard: bring device up: %w", err)
	}

	return &Dialer{
		tnet:       tnet,
		tunDev:     tunDev,
		dev:        dev,
		bind:       wgBind,
		localAddrs: localAddrs,
	}, nil
}

// DialContext establishes a TCP or UDP connection through the WireGuard netstack TUN.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.closed.Load() {
		return nil, net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return d.tnet.DialContext(ctx, network, addr)
}

// DialPacket opens an unbound UDP net.PacketConn through the WireGuard netstack TUN.
func (d *Dialer) DialPacket(ctx context.Context, targetAddr string) (net.PacketConn, error) {
	if d.closed.Load() {
		return nil, net.ErrClosed
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	wantV6 := false
	if host, _, err := net.SplitHostPort(targetAddr); err == nil {
		if ip, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr == nil && ip.Is6() && !ip.Is4In6() {
			wantV6 = true
		}
	}
	var bindIP net.IP
	for _, a := range d.localAddrs {
		if wantV6 && a.Is6() && !a.Is4In6() {
			bindIP = a.AsSlice()
			break
		}
		if !wantV6 && a.Is4() {
			bindIP = a.AsSlice()
			break
		}
	}
	if bindIP == nil {
		if wantV6 {
			bindIP = net.IPv6zero
		} else {
			bindIP = net.IPv4zero
		}
	}
	return d.tnet.ListenUDP(&net.UDPAddr{IP: bindIP})
}

// Net returns the underlying netstack.Net for advanced callers or testing.
func (d *Dialer) Net() *netstack.Net {
	return d.tnet
}

// Device returns the underlying WireGuard device.Device.
func (d *Dialer) Device() *device.Device {
	return d.dev
}

// Close shuts down the WireGuard device and underlying netstack TUN.
func (d *Dialer) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		if d.dev != nil {
			d.dev.Close()
		}
	})
	return d.closeErr
}

// NormalizeKey accepts a 32-byte WireGuard key in base64 (standard, URL, raw) or hex
// and returns its 64-character lowercase hex representation for UAPI.
func NormalizeKey(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty key")
	}

	if len(s) == keySize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == keySize {
			return hex.EncodeToString(b), nil
		}
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(s); err == nil && len(b) == keySize {
			return hex.EncodeToString(b), nil
		}
	}

	return "", fmt.Errorf("must be a 32-byte base64 or 64-char hex key")
}

// UAPIConfig holds normalized parameters for WireGuard UAPI generation.
type UAPIConfig struct {
	PrivateKeyHex   string
	PublicKeyHex    string
	PreSharedKeyHex string
	Endpoint        string
	AllowedIPs      []string
	KeepAlive       time.Duration
	FWMark          uint32
	ListenPort      uint16
}

// BuildUAPI formats a WireGuard UAPI configuration string.
func BuildUAPI(cfg UAPIConfig) (string, error) {
	if len(cfg.PrivateKeyHex) != keySize*2 {
		return "", errors.New("wireguard: private key must be 64-char hex")
	}
	if len(cfg.PublicKeyHex) != keySize*2 {
		return "", errors.New("wireguard: public key must be 64-char hex")
	}

	var b strings.Builder
	b.WriteString("private_key=")
	b.WriteString(cfg.PrivateKeyHex)
	b.WriteByte('\n')

	if cfg.ListenPort > 0 {
		b.WriteString("listen_port=")
		b.WriteString(strconv.FormatUint(uint64(cfg.ListenPort), 10))
		b.WriteByte('\n')
	}
	if cfg.FWMark > 0 {
		b.WriteString("fwmark=")
		b.WriteString(strconv.FormatUint(uint64(cfg.FWMark), 10))
		b.WriteByte('\n')
	}

	b.WriteString("public_key=")
	b.WriteString(cfg.PublicKeyHex)
	b.WriteByte('\n')

	if cfg.PreSharedKeyHex != "" {
		if len(cfg.PreSharedKeyHex) != keySize*2 {
			return "", errors.New("wireguard: preshared key must be 64-char hex")
		}
		b.WriteString("preshared_key=")
		b.WriteString(cfg.PreSharedKeyHex)
		b.WriteByte('\n')
	}

	if ep := strings.TrimSpace(cfg.Endpoint); ep != "" {
		b.WriteString("endpoint=")
		b.WriteString(ep)
		b.WriteByte('\n')
	}

	allowed := cfg.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	for _, rawCIDR := range allowed {
		cidr := strings.TrimSpace(rawCIDR)
		if cidr == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return "", fmt.Errorf("wireguard: invalid allowed_ip %q: %w", cidr, err)
		}
		b.WriteString("allowed_ip=")
		b.WriteString(prefix.Masked().String())
		b.WriteByte('\n')
	}

	if cfg.KeepAlive > 0 {
		secs := int(cfg.KeepAlive.Seconds())
		if secs < 1 {
			secs = 1
		}
		b.WriteString("persistent_keepalive_interval=")
		b.WriteString(strconv.Itoa(secs))
		b.WriteByte('\n')
	}

	return b.String(), nil
}

func parseLocalAddrs(raw []string) ([]netip.Addr, error) {
	if len(raw) == 0 {
		return nil, errors.New("wireguard: at least one local_ip is required")
	}
	addrs := make([]netip.Addr, 0, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("wireguard: invalid local_ip %q: %w", item, err)
			}
			addrs = append(addrs, pfx.Addr())
		} else {
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("wireguard: invalid local_ip %q: %w", item, err)
			}
			addrs = append(addrs, addr)
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("wireguard: at least one local_ip is required")
	}
	return addrs, nil
}

func parseDNSAddrs(raw []string) ([]netip.Addr, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	addrs := make([]netip.Addr, 0, len(raw))
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("wireguard: invalid dns server %q: %w", item, err)
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

func resolveEndpoint(ctx context.Context, endpoint string, resolver dns.Resolver) (string, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", fmt.Errorf("wireguard: invalid endpoint %q: %w", endpoint, err)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return endpoint, nil
	}
	if resolver != nil {
		addrs, err := resolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return "", fmt.Errorf("wireguard: resolve endpoint %q: %w", endpoint, err)
		}
		if len(addrs) == 0 {
			return "", fmt.Errorf("wireguard: no addresses resolved for endpoint %q", host)
		}
		return net.JoinHostPort(addrs[0].String(), port), nil
	}
	udpAddr, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return "", fmt.Errorf("wireguard: resolve endpoint %q: %w", endpoint, err)
	}
	return udpAddr.String(), nil
}
