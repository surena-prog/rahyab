// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !unix && !windows

package caps

func isPrivileged() bool     { return false }
func rawEnginePrereqs() bool { return false }
