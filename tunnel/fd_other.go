// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !linux && !darwin

package tunnel

import (
	"errors"

	"golang.zx2c4.com/wireguard/tun"
)

// TUNFromFD is not available here; on Windows use tun.CreateTUN (Wintun).
func TUNFromFD(int, int) (tun.Device, error) {
	return nil, errors.New("tunnel: TUN from fd is not supported on this platform")
}
