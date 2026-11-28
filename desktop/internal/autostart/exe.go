// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package autostart

import "os"

// executable is the path to start at logon. An AppImage runs from a
// temporary mount, so the AppImage file itself must be started instead.
func executable() (string, error) {
	if p := os.Getenv("APPIMAGE"); p != "" {
		return p, nil
	}
	return os.Executable()
}
