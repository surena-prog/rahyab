// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package main

import "golang.org/x/sys/windows"

// instanceRunning reports whether another Rahyab instance holds the Wails
// single-instance mutex ("wails-app-<UniqueID>-sim").
func instanceRunning() bool {
	const synchronize = 0x00100000
	h, err := windows.OpenMutex(synchronize, false, windows.StringToUTF16Ptr("wails-app-"+instanceID+"-sim"))
	if err != nil {
		return false
	}
	windows.CloseHandle(h)
	return true
}
