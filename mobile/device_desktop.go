// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !android && !ios

package mobile

import (
	"golang.zx2c4.com/wireguard/tun"

	"github.com/rahyab/rahyab-core/engine"
)

// StartDevice starts a session on a desktop TUN device (for example a wintun
// adapter relayed by the elevated helper). Desktop front-ends call this from
// Go; it is not part of the gomobile API (tun.Device is not bindable).
func (c *Core) StartDevice(dev tun.Device, strategy, transports string) error {
	return c.start(engine.ConnectOptions{Device: dev, Strategy: strategy, Transports: splitCSV(transports), AutoFailover: true})
}
