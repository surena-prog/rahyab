// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package caps detects what the current device/process can do, so that only
// runnable strategies are tested.
package caps

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/strategy"
)

// Options for Detect.
type Options struct {
	// ZapretDir is where the zapret2 engine binary (nfqws2 / winws2.exe) and
	// its lua/ directory were installed. Empty: search PATH.
	ZapretDir string
	// NoRaw disables the root engine even if available.
	NoRaw bool
}

// EngineBinary returns the zapret2 binary name for this OS ("" if none).
func EngineBinary() string {
	switch runtime.GOOS {
	case "linux", "android":
		return "nfqws2"
	case "windows":
		return "winws2.exe"
	}
	return ""
}

// Detect probes the device.
func Detect(o Options) strategy.Capabilities {
	c := strategy.Capabilities{
		TCPTTL: desync.CanSetTCPTTL(),
		UDPTTL: desync.CanSetUDPTTL(),
		OOB:    desync.CanSendOOB(),
		Root:   isPrivileged(),
	}
	if o.NoRaw || !c.Root {
		return c
	}
	if bin := EngineBinary(); bin != "" {
		var path string
		if o.ZapretDir != "" {
			p := filepath.Join(o.ZapretDir, bin)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				path = p
			}
		} else if p, err := exec.LookPath(bin); err == nil {
			path = p
		}
		if path != "" {
			c.RawEngine = rawEnginePrereqs()
			c.RawEngineBin = path
		}
	}
	return c
}
