package trectacore

import (
	"strings"
	"testing"
)

func TestParseProcNetRouteDefaultAndIPRoute(t *testing.T) {
	skipFn := func(name string) bool {
		return name == "lo" || strings.HasPrefix(name, "trecta")
	}

	procSample := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
trecta0	00000000	00000000	0003	0	0	1	00000000	0	0	0
wlan0	00000000	0101A8C0	0003	0	0	600	00000000	0	0	0
eth0	00000000	0100A8C0	0003	0	0	100	00000000	0	0	0
eth0	0000A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
`
	ifname, ok := parseProcNetRouteDefault(procSample, skipFn)
	if !ok || ifname != "eth0" {
		t.Fatalf("parseProcNetRouteDefault = (%q, %v), want (eth0, true)", ifname, ok)
	}

	// Non-UP route must be skipped.
	downSample := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0100A8C0	0000	0	0	10	00000000	0	0	0
`
	if name, ok := parseProcNetRouteDefault(downSample, skipFn); ok {
		t.Fatalf("expected down route ignored, got %q", name)
	}

	ipRouteSample := `default via 192.168.1.1 dev wlan0 proto dhcp metric 600
default via 10.0.0.1 dev eth0 proto static metric 100
default dev trecta0 metric 1
`
	gw, dev, ok := parseIPRouteDefault(ipRouteSample, skipFn)
	if !ok || gw != "10.0.0.1" || dev != "eth0" {
		t.Fatalf("parseIPRouteDefault = (%q, %q, %v), want (10.0.0.1, eth0, true)", gw, dev, ok)
	}

	// Dev-only point-to-point default route without gateway IP.
	p2pSample := "default dev ppp0 scope link\n"
	gw, dev, ok = parseIPRouteDefault(p2pSample, skipFn)
	if !ok || gw != "" || dev != "ppp0" {
		t.Fatalf("p2p parseIPRouteDefault = (%q, %q, %v), want ('', ppp0, true)", gw, dev, ok)
	}
}
