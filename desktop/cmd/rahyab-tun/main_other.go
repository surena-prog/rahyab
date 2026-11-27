// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !windows

// Command rahyab-tun is the elevated TUN helper of Rahyab for Windows.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "rahyab-tun is only needed on Windows")
	os.Exit(1)
}
