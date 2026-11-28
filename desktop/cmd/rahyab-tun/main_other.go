// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !windows && !linux

// Command rahyab-tun is the privileged TUN helper of Rahyab (Windows and Linux).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "rahyab-tun is only needed on Windows and Linux")
	os.Exit(1)
}
