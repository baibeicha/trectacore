package ssrf

import (
	"errors"
	"net/netip"
	"testing"
)

func TestGuardDefaultBlocksPrivateAndMetadata(t *testing.T) {
	g, err := NewGuard(Policy{DenyPrivateNetworks: true})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.5",
		"172.16.10.1",
		"192.168.1.1",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"fd00:ec2::254",
		"fd20:ce::254",
		"100.64.0.1",
		"100.127.255.254",
		"fe80::1",
		"fc00::1",
		"0.0.0.0",
		"224.0.0.1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := g.CheckAddr(addr); !errors.Is(err, ErrBlocked) {
			t.Errorf("expected %s to be blocked, got %v", raw, err)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if err := g.CheckAddr(addr); err != nil {
			t.Errorf("expected %s to be allowed, got %v", raw, err)
		}
	}
}

func TestGuardAllowAndDenyPrecedence(t *testing.T) {
	g, err := NewGuard(Policy{
		DenyPrivateNetworks: true,
		AllowCIDRs:          []string{"10.10.0.0/16", "127.0.0.1/32"},
		DenyCIDRs:           []string{"10.10.5.0/24", "1.1.1.1/32"},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	control := g.DialerControl()
	if err := control("tcp", "127.0.0.1:8080", nil); err != nil {
		t.Fatalf("expected explicitly allowed loopback to pass, got %v", err)
	}
	if err := control("tcp", "10.10.1.5:443", nil); err != nil {
		t.Fatalf("expected allowed internal subnet to pass, got %v", err)
	}
	if err := control("tcp", "10.10.5.10:443", nil); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected deny CIDR to win over allow CIDR, got %v", err)
	}
	if err := control("tcp", "1.1.1.1:443", nil); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected explicit deny of public IP to block, got %v", err)
	}
}

func TestGuardPacketControl(t *testing.T) {
	var nilGuard *Guard
	if nilGuard.PacketControl() != nil {
		t.Fatal("expected nil Guard.PacketControl() to return nil")
	}

	g, err := NewGuard(Policy{
		DenyPrivateNetworks: true,
		DenyPorts:           []uint16{19, 11211},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	pc := g.PacketControl()
	if pc == nil {
		t.Fatal("expected non-nil PacketControl")
	}

	blocked := []string{
		"127.0.0.1:53",
		"169.254.169.254:53",
		"[::ffff:127.0.0.1]:53",
		"[::ffff:169.254.169.254]:80",
		"[fd00:ec2::254]:53",
		"[fd20:ce::254]:53",
		"100.64.0.1:53",
		"1.1.1.1:19",
		"8.8.8.8:11211",
		"not-an-addr",
	}
	for _, target := range blocked {
		if err := pc("udp", target, nil); !errors.Is(err, ErrBlocked) {
			t.Errorf("PacketControl(%q) = %v, want ErrBlocked", target, err)
		}
	}

	allowed := []string{
		"1.1.1.1:53",
		"[2606:4700:4700::1111]:53",
	}
	for _, target := range allowed {
		if err := pc("udp", target, nil); err != nil {
			t.Errorf("PacketControl(%q) unexpected error: %v", target, err)
		}
	}
}
