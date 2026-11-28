// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package main

import (
	"encoding/hex"
	"testing"
)

// The xattr setcap writes for "cap_net_admin=ep".
func TestFileCaps(t *testing.T) {
	got := hex.EncodeToString(fileCaps(capNetAdmin))
	const want = "0100000200100000000000000000000000000000"
	if got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestToolIgnoresPATH(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if p := tool("ip"); p[0] != '/' {
		t.Fatalf("tool(ip) = %q, want an absolute system path", p)
	}
}
