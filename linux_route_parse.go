package trectacore

import (
	"net/netip"
	"strconv"
	"strings"
)

var linuxFakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

// parseProcNetRouteDefault parses Linux /proc/net/route text and returns the
// interface name of the lowest-metric UP IPv4 default route (Destination=00000000,
// Mask=00000000) that passes shouldSkipIf.
func parseProcNetRouteDefault(content string, shouldSkipIf func(string) bool) (string, bool) {
	bestMetric := int(^uint(0) >> 1)
	var bestIf string

	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		ifname := fields[0]
		if ifname == "Iface" || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x1 == 0 { // RTF_UP
			continue
		}
		if shouldSkipIf != nil && shouldSkipIf(ifname) {
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			metric = bestMetric - 1
		}
		if bestIf == "" || metric < bestMetric {
			bestMetric = metric
			bestIf = ifname
		}
	}
	return bestIf, bestIf != ""
}

// parseIPRouteDefault parses `ip -4 route show default` output and returns the
// gateway IP, device name, and lowest metric among non-skipped default routes.
func parseIPRouteDefault(out string, shouldSkipIf func(string) bool) (gw, dev string, ok bool) {
	bestMetric := int(^uint(0) >> 1)

	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "default" {
			continue
		}
		var curGW, curDev string
		curMetric := 0
		haveMetric := false
		for i := 1; i < len(fields)-1; i++ {
			switch fields[i] {
			case "via":
				curGW = fields[i+1]
			case "dev":
				curDev = fields[i+1]
			case "metric":
				if m, err := strconv.Atoi(fields[i+1]); err == nil {
					curMetric = m
					haveMetric = true
				}
			}
		}
		if curDev == "" && curGW == "" {
			continue
		}
		if curDev != "" && shouldSkipIf != nil && shouldSkipIf(curDev) {
			continue
		}
		if !haveMetric {
			curMetric = 0
		}
		if !ok || curMetric < bestMetric {
			bestMetric = curMetric
			gw = curGW
			dev = curDev
			ok = true
		}
	}
	return gw, dev, ok
}
