// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package routing

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// ErrBlocked is returned for connections matching a block rule.
var ErrBlocked = errors.New("routing: blocked by rule")

// ContextDialer is anything with DialContext (netstack, netx.Dialer, ...).
type ContextDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Dialer sends each connection through Proxy or Direct according to Router.
type Dialer struct {
	Router   *Router
	Proxy    ContextDialer // the tunnel
	Direct   ContextDialer // protected sockets outside the VPN
	Resolver *net.Resolver // for ResolveForIPRules (should be the protected resolver)
	// OnDecision observes decisions (logs / statistics).
	OnDecision func(host string, a Action)
}

// DialContext implements the SOCKS upstream interface.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	a := d.decide(ctx, host)
	if d.OnDecision != nil {
		d.OnDecision(host, a)
	}
	switch a {
	case Block:
		return nil, ErrBlocked
	case Direct:
		if d.Direct == nil {
			return nil, errors.New("routing: no direct dialer")
		}
		return d.Direct.DialContext(ctx, network, net.JoinHostPort(host, port))
	}
	return d.Proxy.DialContext(ctx, network, address)
}

func (d *Dialer) decide(ctx context.Context, host string) Action {
	r := d.Router
	if r == nil {
		return Proxy
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if a, ok := r.MatchIP(ip); ok {
			return a
		}
		return r.def
	}
	if a, ok := r.MatchDomain(host); ok {
		return a
	}
	if r.ResolveForIPRules && r.HasIPRules() && d.Resolver != nil {
		if addrs, err := d.Resolver.LookupNetIP(ctx, "ip", host); err == nil && len(addrs) > 0 {
			if a, ok := r.MatchIP(addrs[0]); ok {
				return a
			}
		}
	}
	return r.def
}
