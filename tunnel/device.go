// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package tunnel moves IP packets between a local packet device (an OS TUN
// interface or an in-process gVisor netstack) and a WARP session (MASQUE
// CONNECT-IP or WireGuard), with automatic reconnection.
package tunnel

import (
	"fmt"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Offset reserved in front of every packet buffer; large enough for the
// virtio-net header of Linux TUN devices with offloads.
const bufOffset = 16

// NewNetstack creates an in-process network stack. Applications reach the
// tunnel through the returned *netstack.Net (Dial / Listen) — this is used
// for the SOCKS5 proxy and for scanning strategies without any OS VPN.
func NewNetstack(addrs []netip.Addr, dns []netip.Addr, mtu int) (tun.Device, *netstack.Net, error) {
	if mtu == 0 {
		mtu = 1280
	}
	return netstack.CreateNetTUN(addrs, dns, mtu)
}

// ParseAddrs parses the WARP interface addresses ("172.16.0.2", "2606:...").
func ParseAddrs(list ...string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range list {
		if s == "" {
			continue
		}
		s = strings.SplitN(s, "/", 2)[0]
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("address %q: %w", s, err)
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no interface address")
	}
	return out, nil
}

// DefaultDNS are resolvers used inside the tunnel.
var DefaultDNS = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("1.0.0.1"),
	netip.MustParseAddr("2606:4700:4700::1111"),
}
