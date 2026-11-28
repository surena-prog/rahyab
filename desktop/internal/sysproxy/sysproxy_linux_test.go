// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package sysproxy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeDesk emulates gsettings and kreadconfig/kwriteconfig.
type fakeDesk struct {
	gnome map[string]string // key -> GVariant text
	kde   map[string]string
	calls []string
}

func (f *fakeDesk) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	switch {
	case name == "gsettings" && args[0] == "get":
		return f.gnome[args[2]] + "\n", nil
	case name == "gsettings" && args[0] == "set":
		f.gnome[args[2]] = args[3]
	case strings.HasPrefix(name, "kreadconfig"):
		return f.kde[args[len(args)-1]] + "\n", nil
	case strings.HasPrefix(name, "kwriteconfig"):
		f.kde[args[len(args)-2]] = args[len(args)-1]
	}
	return "", nil
}

func TestLinuxGnomeAndKDE(t *testing.T) {
	f := &fakeDesk{
		gnome: map[string]string{"mode": "'manual'", "autoconfig-url": "''"},
		kde:   map[string]string{"ProxyType": "4", "Proxy Config Script": ""},
	}
	m := &Manager{BackupPath: filepath.Join(t.TempDir(), "b.json"), sys: &linuxBackend{run: f.run, gnome: true, kde: "6"}}
	pac := "http://127.0.0.1:10809/proxy.pac?t=1"
	if err := m.Apply(pac); err != nil {
		t.Fatal(err)
	}
	if f.gnome["mode"] != "'auto'" || f.gnome["autoconfig-url"] != "'"+pac+"'" {
		t.Fatalf("gnome %v", f.gnome)
	}
	if f.kde["ProxyType"] != "2" || f.kde["Proxy Config Script"] != pac {
		t.Fatalf("kde %v", f.kde)
	}
	// A crash and a second Apply must keep the original backup.
	if err := m.Apply("http://127.0.0.1:10810/proxy.pac?t=2"); err != nil {
		t.Fatal(err)
	}
	if err := m.Restore(); err != nil {
		t.Fatal(err)
	}
	if f.gnome["mode"] != "'manual'" || f.gnome["autoconfig-url"] != "''" {
		t.Fatalf("gnome not restored: %v", f.gnome)
	}
	if f.kde["ProxyType"] != "4" {
		t.Fatalf("kde not restored: %v", f.kde)
	}
	if m.Pending() {
		t.Fatal("backup left behind")
	}
}

func TestLinuxRestoreKeepsUserChange(t *testing.T) {
	f := &fakeDesk{gnome: map[string]string{"mode": "'none'", "autoconfig-url": "''"}}
	m := &Manager{BackupPath: filepath.Join(t.TempDir(), "b.json"), sys: &linuxBackend{run: f.run, gnome: true}}
	if err := m.Apply("http://127.0.0.1:1/proxy.pac"); err != nil {
		t.Fatal(err)
	}
	f.gnome["mode"] = "'manual'" // the user changed it meanwhile
	if err := m.Restore(); err != nil {
		t.Fatal(err)
	}
	if f.gnome["mode"] != "'manual'" {
		t.Fatal("user change overwritten")
	}
}

func TestGVQuote(t *testing.T) {
	for _, s := range []string{"", "a'b", `c\d`, "http://x/proxy.pac?a=1&b=2"} {
		if got := unquoteGV(quoteGV(s)); got != s {
			t.Errorf("%q -> %q", s, got)
		}
	}
}

// Real gsettings with the keyfile backend (skipped without the schema).
func TestRealGsettings(t *testing.T) {
	if _, err := exec.LookPath("gsettings"); err != nil {
		t.Skip("no gsettings")
	}
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("GSETTINGS_BACKEND", "keyfile")
	if out, err := execRun("gsettings", "list-schemas"); err != nil || !strings.Contains(out, gnomeSchema+"\n") {
		t.Skip("schema not installed")
	}
	b := &linuxBackend{run: execRun, gnome: true}
	m := &Manager{BackupPath: filepath.Join(home, "b.json"), sys: b}
	before, err := b.Get()
	if err != nil {
		t.Fatal(err)
	}
	pac := "http://127.0.0.1:10809/proxy.pac?t=9"
	if err := m.Apply(pac); err != nil {
		t.Fatal(err)
	}
	got, _ := b.Get()
	if got.Flags&TypeAutoURL == 0 || got.AutoConfigURL != pac {
		t.Fatalf("%+v", got)
	}
	if err := m.Restore(); err != nil {
		t.Fatal(err)
	}
	after, _ := b.Get()
	if after.Services["gnome"].Raw != before.Services["gnome"].Raw || after.AutoConfigURL != before.AutoConfigURL {
		t.Fatalf("before %+v after %+v", before, after)
	}
	if _, err := os.Stat(filepath.Join(home, "glib-2.0", "settings", "keyfile")); err != nil {
		t.Fatal("keyfile backend not used:", err)
	}
}
