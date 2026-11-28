// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !windows && !linux && !darwin

package autostart

import "errors"

// Enabled reports whether autostart is on (unsupported here).
func Enabled() bool { return false }

// Set is not implemented on this platform.
func Set(bool) error { return errors.New("autostart is not supported on this platform") }
