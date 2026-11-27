// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package httpproxy

import (
	"net"

	"golang.org/x/net/proxy"
)

// SOCKS5 returns a DialFunc through a local SOCKS5 server (the core). Host
// names are passed to the server unresolved, so DNS happens through WARP.
func SOCKS5(addr string) (DialFunc, error) {
	d, err := proxy.SOCKS5("tcp", addr, nil, &net.Dialer{})
	if err != nil {
		return nil, err
	}
	cd := d.(proxy.ContextDialer)
	return cd.DialContext, nil
}
