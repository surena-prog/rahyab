// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package tunnel

import "golang.zx2c4.com/wireguard/tun"

// TUNFromFD adopts a TUN file descriptor created by the platform, e.g. the
// one returned by Android VpnService.Builder.establish().detachFd().
func TUNFromFD(fd int, _ int) (tun.Device, error) {
	dev, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	return dev, err
}
