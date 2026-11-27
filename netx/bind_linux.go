// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package netx

import "syscall"

func bindToDevice(fd uintptr, _ string, iface string) error {
	return syscall.BindToDevice(int(fd), iface)
}
