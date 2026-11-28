// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package sysproxy

import (
	"path/filepath"
	"reflect"
	"testing"
)

type fake struct{ s Settings }

func (f *fake) Get() (Settings, error) { return f.s, nil }
func (f *fake) Set(s Settings) error   { f.s = s; return nil }

func mgr(t *testing.T, f *fake) *Manager {
	return &Manager{BackupPath: filepath.Join(t.TempDir(), "b.json"), sys: f}
}

var user = Settings{Flags: TypeDirect | TypeProxy, ProxyServer: "10.0.0.1:3128", ProxyBypass: "<local>"}

func TestApplyRestore(t *testing.T) {
	f := &fake{s: user}
	m := mgr(t, f)
	if err := m.Apply("http://127.0.0.1:10880/proxy.pac?v=1"); err != nil {
		t.Fatal(err)
	}
	if f.s.Flags != TypeDirect|TypeAutoURL || f.s.AutoConfigURL == "" || !m.Pending() {
		t.Fatalf("%+v", f.s)
	}
	if err := m.Restore(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.s, user) || m.Pending() {
		t.Fatalf("not restored: %+v", f.s)
	}
	if err := m.Restore(); err != nil { // idempotent
		t.Fatal(err)
	}
}

// After a crash the backup survives; a second Apply (new port, new
// cache-buster) must keep the user's original settings, not save ours.
func TestCrashThenApply(t *testing.T) {
	f := &fake{s: user}
	m := mgr(t, f)
	_ = m.Apply("http://127.0.0.1:10880/proxy.pac?v=1")
	m2 := &Manager{BackupPath: m.BackupPath, sys: f}
	if err := m2.Apply("http://127.0.0.1:10880/proxy.pac?v=2"); err != nil {
		t.Fatal(err)
	}
	_ = m2.Restore()
	if !reflect.DeepEqual(f.s, user) {
		t.Fatalf("lost user settings: %+v", f.s)
	}
}

// If the user changed the proxy while connected, restore leaves it alone.
func TestUserChangedMeanwhile(t *testing.T) {
	f := &fake{s: user}
	m := mgr(t, f)
	_ = m.Apply("http://127.0.0.1:10880/proxy.pac?v=1")
	mine := Settings{Flags: TypeDirect | TypeAutoURL, AutoConfigURL: "http://corp/wpad.dat"}
	f.s = mine
	if err := m.Restore(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.s, mine) || m.Pending() {
		t.Fatalf("%+v", f.s)
	}
}

func TestPrefix(t *testing.T) {
	if p := ourPrefix("http://127.0.0.1:10881/proxy.pac?v=9"); p != "http://127.0.0.1:10881/proxy.pac" {
		t.Fatal(p)
	}
}
