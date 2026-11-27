// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package helperctl is the app side of TUN mode: it installs the elevated
// helper once (one UAC prompt), starts it through Task Scheduler without
// further prompts, and turns its pipe into a tun.Device for the engine.
package helperctl

import "errors"

// ErrUnsupported is returned where TUN mode is not implemented.
var ErrUnsupported = errors.New("TUN mode is not supported on this platform")

// ErrCancelled means the user declined the UAC prompt.
var ErrCancelled = errors.New("administrator permission was not granted")

// HelperExe is the helper's file name, shipped next to the app.
const HelperExe = "rahyab-tun.exe"
