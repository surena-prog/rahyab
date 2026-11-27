// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !unix && !windows

package desync

import "errors"

var errUnsupported = errors.New("desync: socket option not supported on this platform")

func getTTL(uintptr, bool) (int, error)     { return 0, errUnsupported }
func setTTL(uintptr, bool, int) error       { return errUnsupported }
func sendOOB(uintptr, []byte) (bool, error) { return true, errUnsupported }

const oobSupported = false
