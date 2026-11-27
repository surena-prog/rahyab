// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux || darwin || windows || freebsd || openbsd

package tunnel

import "golang.zx2c4.com/wireguard/tun"

// CreateTUN creates an OS TUN interface (desktop: Linux needs CAP_NET_ADMIN,
// Windows needs administrator rights and wintun.dll next to the binary).
// Addresses and routes must then be configured by the caller / front-end
// (keep the WARP endpoint routed outside the tunnel, or bind tunnel sockets
// to the physical interface with netx.Dialer.Interface).
func CreateTUN(name string, mtu int) (tun.Device, error) {
	if mtu == 0 {
		mtu = 1280
	}
	return tun.CreateTUN(name, mtu)
}
