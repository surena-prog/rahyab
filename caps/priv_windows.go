// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build windows

package caps

import "golang.org/x/sys/windows"

func isPrivileged() bool { return windows.GetCurrentProcessToken().IsElevated() }

// rawEnginePrereqs: winws2 ships WinDivert next to the binary.
func rawEnginePrereqs() bool { return true }
