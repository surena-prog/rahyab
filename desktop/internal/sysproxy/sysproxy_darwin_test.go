// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build darwin

package sysproxy

import (
	"path/filepath"
	"strings"
	"testing"
)

type fakeMac struct {
	url, on map[string]string
}

func (f *fakeMac) run(name string, args ...string) (string, error) {
	switch args[0] {
	case "-listallnetworkservices":
		return "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nUSB 10/100/1000 LAN\n*Bluetooth PAN\n", nil
	case "-getautoproxyurl":
		u := f.url[args[1]]
		if u == "" {
			u = "(null)"
		}
		return "URL: " + u + "\nEnabled: " + f.on[args[1]] + "\n", nil
	case "-setautoproxyurl":
		f.url[args[1]], f.on[args[1]] = args[2], "Yes"
	case "-setautoproxystate":
		f.on[args[1]] = map[string]string{"on": "Yes", "off": "No"}[args[2]]
	}
	return "", nil
}

func TestDarwinServices(t *testing.T) {
	f := &fakeMac{
		url: map[string]string{"Wi-Fi": "http://corp/wpad.dat"},
		on:  map[string]string{"Wi-Fi": "No", "USB 10/100/1000 LAN": "No"},
	}
	m := &Manager{BackupPath: filepath.Join(t.TempDir(), "b.json"), sys: &darwinBackend{run: f.run}}
	pac := "http://127.0.0.1:10809/proxy.pac"
	if err := m.Apply(pac); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Wi-Fi", "USB 10/100/1000 LAN"} {
		if f.url[s] != pac || f.on[s] != "Yes" {
			t.Fatalf("%s: %q %q", s, f.url[s], f.on[s])
		}
	}
	if _, ok := f.url["Bluetooth PAN"]; ok {
		t.Fatal("disabled service touched")
	}
	if err := m.Restore(); err != nil {
		t.Fatal(err)
	}
	if f.url["Wi-Fi"] != "http://corp/wpad.dat" || f.on["Wi-Fi"] != "No" || f.on["USB 10/100/1000 LAN"] != "No" {
		t.Fatalf("not restored: %v %v", f.url, f.on)
	}
	_ = strings.TrimSpace
}
