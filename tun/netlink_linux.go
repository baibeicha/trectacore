//go:build linux

package tun

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

var nlSeqCounter atomic.Uint32

func nextNLSeq() uint32 {
	return nlSeqCounter.Add(1)
}

func openNetlinkRouteSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	// Safeguard against unbounded blocking on malformed kernel replies.
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3})
	return fd, nil
}

func sendNetlinkAndWaitAck(msg []byte, seq uint32) error {
	fd, err := openNetlinkRouteSocket()
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()

	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}

	buf := make([]byte, 8192)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		done, errno, err := parseNetlinkAck(buf[:n], seq)
		if err != nil {
			return err
		}
		if done {
			if errno != 0 {
				return unix.Errno(errno)
			}
			return nil
		}
	}
}

func nlSetLinkMTUAndState(ifIndex, mtu int, up bool) error {
	seq := nextNLSeq()
	msg := encodeNetlinkLinkMsg(seq, ifIndex, mtu, up)
	return sendNetlinkAndWaitAck(msg, seq)
}

func nlReplaceIPv4Addr(ifIndex int, prefix netip.Prefix) error {
	seq := nextNLSeq()
	msg, err := encodeNetlinkIPv4AddrMsg(seq, ifIndex, prefix)
	if err != nil {
		return err
	}
	return sendNetlinkAndWaitAck(msg, seq)
}

func nlRouteIPv4(add bool, dst netip.Prefix, gw netip.Addr, oif int, metric uint32) error {
	seq := nextNLSeq()
	msg, err := encodeNetlinkIPv4RouteMsg(seq, add, dst, gw, oif, metric)
	if err != nil {
		return err
	}
	err = sendNetlinkAndWaitAck(msg, seq)
	if !add && (errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT)) {
		return nil
	}
	return err
}

func nlDefaultIPv4Gateway(tunName string) (gw netip.Addr, dev string, ok bool, err error) {
	fd, err := openNetlinkRouteSocket()
	if err != nil {
		return netip.Addr{}, "", false, err
	}
	defer func() { _ = unix.Close(fd) }()

	seq := nextNLSeq()
	req := encodeNetlinkRouteDumpReq(seq)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return netip.Addr{}, "", false, err
	}

	skipFn := func(name string) bool {
		if name == tunName {
			return true
		}
		return isTrectaTUNOrLoopback(name)
	}
	ifNameByIdx := func(idx int) string {
		iface, err := net.InterfaceByIndex(idx)
		if err != nil || iface == nil {
			return ""
		}
		return iface.Name
	}

	var all []byte
	buf := make([]byte, 16384)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return netip.Addr{}, "", false, err
		}
		all = append(all, buf[:n]...)
		cGW, cDev, cOK, done := parseNetlinkRouteDumpDefault(buf[:n], ifNameByIdx, skipFn)
		if done || n == 0 {
			gw, dev, ok, _ = parseNetlinkRouteDumpDefault(all, ifNameByIdx, skipFn)
			return gw, dev, ok, nil
		}
		_ = cGW
		_ = cDev
		_ = cOK
	}
}

// Diagnose inspects Linux TUN prerequisites, sudo PATH presence, capabilities,
// /dev/net/tun accessibility, and DNS configuration permissions.
func Diagnose() Diagnostic {
	exe, _ := os.Executable()
	realExe := exe
	if exe != "" {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			realExe = resolved
		}
	}
	d := baseDiagnostic(exe, realExe)
	d.IsRoot = os.Geteuid() == 0

	if statusRaw, err := os.ReadFile("/proc/self/status"); err == nil {
		const capNetAdminBit = 12
		d.HasCapNetAdm = d.IsRoot || hasCapInProcStatus(string(statusRaw), capNetAdminBit)
	} else {
		d.HasCapNetAdm = d.IsRoot
	}

	if _, err := exec.LookPath("ip"); err == nil {
		d.HasIPCmd = true
	}

	// Check whether `trecta` is visible inside standard sudo secure_path directories.
	for _, sysPath := range []string{"/usr/local/bin/trecta", "/usr/bin/trecta"} {
		if st, err := os.Stat(sysPath); err == nil && !st.IsDir() {
			d.InSudoPath = true
			if tgt, rerr := os.Readlink(sysPath); rerr == nil {
				d.SymlinkTarget = tgt
			} else {
				d.SymlinkTarget = sysPath
			}
			break
		}
	}
	if !d.InSudoPath && (realExe == "/usr/local/bin/trecta" || realExe == "/usr/bin/trecta") {
		d.InSudoPath = true
		d.SymlinkTarget = realExe
	}

	if _, err := os.Stat("/dev/net/tun"); err != nil {
		d.TunDeviceOK = false
		d.TunDeviceErr = err.Error()
		d.Issues = append(d.Issues, "/dev/net/tun unavailable: "+err.Error())
		d.Hints = append(d.Hints, "Load the TUN kernel module: sudo modprobe tun")
	} else if d.HasCapNetAdm {
		if f, oerr := os.OpenFile("/dev/net/tun", os.O_RDWR, 0); oerr == nil {
			_ = f.Close()
			d.TunDeviceOK = true
		} else {
			d.TunDeviceOK = false
			d.TunDeviceErr = oerr.Error()
			d.Issues = append(d.Issues, "cannot open /dev/net/tun: "+oerr.Error())
		}
	} else {
		d.TunDeviceOK = true // device node exists, just missing root/cap_net_admin
	}

	healthy, symlinkTarget, content := isSystemdResolvedActive()
	if shouldUseSystemdResolved(healthy, symlinkTarget, content) {
		d.DNSMode = "systemd-resolved"
		_, polkitErr := os.Stat("/etc/polkit-1/rules.d/49-trecta-resolved.rules")
		d.DNSWritable = d.IsRoot || (d.HasCapNetAdm && polkitErr == nil)
		if !d.DNSWritable {
			d.DNSErr = "resolvectl link DNS requires root or trecta polkit rule"
		}
	} else {
		d.DNSMode = "/etc/resolv.conf"
		if f, oerr := os.OpenFile(systemResolvConfPath, os.O_WRONLY|os.O_APPEND, 0o644); oerr == nil {
			_ = f.Close()
			d.DNSWritable = true
		} else {
			d.DNSWritable = false
			d.DNSErr = oerr.Error()
		}
	}

	if !d.HasCapNetAdm {
		d.Issues = append(d.Issues, "missing CAP_NET_ADMIN / root privileges for TUN device & routes")
	}
	if !d.DNSWritable && !d.IsRoot {
		d.Issues = append(d.Issues, "DNS routing ("+d.DNSMode+") requires root privileges ("+d.DNSErr+")")
	}
	if !d.InSudoPath && exe != "" {
		d.Issues = append(d.Issues, "binary not in sudo secure_path (/usr/local/bin/trecta missing; go install places it in ~/go/bin)")
		d.Hints = append(d.Hints, "Run `trecta tun install` (auto-prompts sudo once, enables `sudo trecta` + rootless TUN)")
	}
	if !d.IsRoot && (!d.HasCapNetAdm || !d.DNSWritable) {
		d.Hints = append(d.Hints, "Run `trecta tun install` once (or start with `sudo trecta serve --tun`)")
	}

	d.Ready = d.TunDeviceOK && d.HasCapNetAdm && d.DNSWritable
	return d
}
