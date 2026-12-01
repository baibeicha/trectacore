// Package chain implements a composite transport.Dialer that tunnels
// connections sequentially through an ordered list of proxy hops.
package chain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/baibeicha/trectacore/transport"
)

// ConnDialer upgrades or tunnels an existing net.Conn to reach a target address.
type ConnDialer interface {
	DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error)
}

// Hop represents a single proxy hop in a Chain.
type Hop struct {
	// Addr is the address of this hop as dialed by the previous hop.
	// It is optional for the first hop when Dialer already knows its endpoint.
	Addr string

	// Dialer is used when this hop is the first hop in the chain, and is also
	// checked for ConnDialer if ConnDialer is nil.
	Dialer transport.Dialer

	// ConnDialer is used to layer this hop over an existing connection when
	// it is not the first hop. If nil, Dialer is type-asserted to ConnDialer.
	ConnDialer ConnDialer
}

// Chain dials through an ordered sequence of hops to reach a destination.
type Chain struct {
	hops []Hop
}

// New validates hops and returns a composite Chain Dialer.
func New(hops ...Hop) (*Chain, error) {
	if len(hops) == 0 {
		return nil, errors.New("chain: at least one hop is required")
	}

	copied := make([]Hop, len(hops))
	for i, h := range hops {
		if i == 0 && h.Dialer == nil {
			return nil, errors.New("chain: first hop requires Dialer")
		}
		if i > 0 {
			if strings.TrimSpace(h.Addr) == "" {
				return nil, fmt.Errorf("chain: hop %d requires Addr", i)
			}
			if h.ConnDialer == nil {
				cd, ok := h.Dialer.(ConnDialer)
				if !ok || cd == nil {
					return nil, fmt.Errorf("chain: hop %d does not implement ConnDialer", i)
				}
				h.ConnDialer = cd
			}
		} else if h.ConnDialer == nil {
			if cd, ok := h.Dialer.(ConnDialer); ok {
				h.ConnDialer = cd
			}
		}
		copied[i] = h
	}

	return &Chain{hops: copied}, nil
}

// DialContext establishes a connection through all hops in the chain to addr.
func (c *Chain) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(c.hops) == 1 {
		return c.hops[0].Dialer.DialContext(ctx, network, addr)
	}

	conn, err := c.hops[0].Dialer.DialContext(ctx, "tcp", c.hops[1].Addr)
	if err != nil {
		return nil, fmt.Errorf("chain: hop 0 (%s): %w", c.hops[1].Addr, err)
	}

	return c.tunnelFrom(ctx, conn, 1, network, addr)
}

// DialOnConn layers all hops in the chain over an existing connection that is
// already connected to the first hop.
func (c *Chain) DialOnConn(ctx context.Context, conn net.Conn, network, addr string) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("chain: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.hops[0].ConnDialer == nil {
		return nil, errors.New("chain: hop 0 does not implement ConnDialer")
	}
	return c.tunnelFrom(ctx, conn, 0, network, addr)
}

func (c *Chain) tunnelFrom(ctx context.Context, conn net.Conn, startIdx int, network, addr string) (net.Conn, error) {
	cur := conn
	for i := startIdx; i < len(c.hops); i++ {
		nextNet := "tcp"
		nextAddr := ""
		if i+1 < len(c.hops) {
			nextAddr = c.hops[i+1].Addr
		} else {
			nextNet = network
			nextAddr = addr
		}

		nextConn, err := c.hops[i].ConnDialer.DialOnConn(ctx, cur, nextNet, nextAddr)
		if err != nil {
			_ = cur.Close()
			return nil, fmt.Errorf("chain: hop %d (%s): %w", i, nextAddr, err)
		}
		cur = nextConn
	}
	return cur, nil
}
