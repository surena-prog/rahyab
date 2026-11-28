// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package helperctl is the app side of TUN mode: it installs the privileged
// helper once (one UAC prompt on Windows, one pkexec password prompt on
// Linux), then starts it without further prompts and turns what it hands
// back (a pipe on Windows, the TUN file descriptor on Linux) into a
// tun.Device for the engine.
package helperctl

import "errors"

// ErrUnsupported is returned where TUN mode is not implemented.
var ErrUnsupported = errors.New("TUN mode is not supported on this platform")

// ErrCancelled means the user declined the UAC / password prompt.
var ErrCancelled = errors.New("administrator permission was not granted")

// HelperExe (helperExe per platform) is the helper's file name.
const HelperExe = helperExe
