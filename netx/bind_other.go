// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !linux && !darwin && !windows

package netx

import "errors"

func bindToDevice(uintptr, string, string) error {
	return errors.New("netx: binding to an interface is not supported on this platform")
}
