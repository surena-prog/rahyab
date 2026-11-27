// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build unix

package caps

import (
	"os"
	"os/exec"
	"runtime"
)

func isPrivileged() bool { return os.Geteuid() == 0 }

// rawEnginePrereqs: on Linux the engine needs nftables (or iptables) to send
// the endpoint's packets to NFQUEUE.
func rawEnginePrereqs() bool {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		return false
	}
	if _, err := exec.LookPath("nft"); err == nil {
		return true
	}
	_, err := exec.LookPath("iptables")
	return err == nil
}
