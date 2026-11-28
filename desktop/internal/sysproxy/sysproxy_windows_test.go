// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build windows

package sysproxy

import (
	"path/filepath"
	"reflect"
	"testing"
)

// TestWinINETRoundTrip uses the real WinINET API: read, point at a PAC,
// read back, restore. It changes the current user's proxy for a moment,
// which is fine on CI runners and dev machines (it is put back).
func TestWinINETRoundTrip(t *testing.T) {
	w := winBackend{}
	orig, err := w.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	t.Logf("current: %+v", orig)
	if orig.Flags == 0 { // Wine; Set writes "direct" for an empty value
		orig.Flags = TypeDirect
	}
	m := &Manager{BackupPath: filepath.Join(t.TempDir(), "b.json"), sys: w}
	pac := "http://127.0.0.1:10881/proxy.pac?v=42"
	if err := m.Apply(pac); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	got, err := w.Get()
	if err != nil {
		_ = m.Restore()
		t.Fatalf("Get after Apply: %v", err)
	}
	if got.AutoConfigURL != pac || got.Flags&TypeAutoURL == 0 {
		_ = m.Restore()
		t.Fatalf("not applied: %+v", got)
	}
	if err := m.Restore(); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	back, err := w.Get()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, orig) {
		t.Fatalf("not restored:\n got %+v\nwant %+v", back, orig)
	}
}
