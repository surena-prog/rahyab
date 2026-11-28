// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package autostart

import (
	"os"
	"strings"
	"testing"
)

func TestLinuxEntry(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPIMAGE", "/home/u/Apps/Rahyab $x.AppImage")
	if Enabled() {
		t.Fatal("enabled before Set")
	}
	if err := Set(true); err != nil {
		t.Fatal(err)
	}
	if !Enabled() {
		t.Fatal("not enabled after Set")
	}
	p, _ := entryPath()
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), `Exec="/home/u/Apps/Rahyab \\$x.AppImage" --autostart`) {
		t.Fatalf("%s", b)
	}
	if err := Set(false); err != nil || Enabled() {
		t.Fatal("still enabled", err)
	}
	if err := Set(false); err != nil {
		t.Fatal(err)
	}
}
