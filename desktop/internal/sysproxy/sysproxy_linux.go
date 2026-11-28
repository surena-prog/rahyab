// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package sysproxy

import (
	"errors"
	"os"
	"os/exec"
	"strings"
)

// Linux desktops keep their own proxy settings; browsers and most GUI apps
// follow the desktop's. GNOME-based desktops (GNOME, Cinnamon, Budgie,
// Unity, Pantheon...) use gsettings; KDE Plasma uses kioslaverc.
func platform() backend {
	b := &linuxBackend{run: execRun}
	if _, err := exec.LookPath("gsettings"); err == nil {
		if out, err := b.run("gsettings", "list-schemas"); err == nil && strings.Contains(out, "org.gnome.system.proxy\n") {
			b.gnome = true
		}
	}
	desk := strings.ToUpper(os.Getenv("XDG_CURRENT_DESKTOP") + ":" + os.Getenv("DESKTOP_SESSION"))
	if strings.Contains(desk, "KDE") || strings.Contains(desk, "PLASMA") {
		for _, v := range []string{"6", "5"} {
			if _, err := exec.LookPath("kwriteconfig" + v); err == nil {
				b.kde = v
				break
			}
		}
	}
	if !b.gnome && b.kde == "" {
		return nil
	}
	return b
}

type linuxBackend struct {
	run   runner
	gnome bool
	kde   string // kwriteconfig version: "6", "5" or ""
}

const gnomeSchema = "org.gnome.system.proxy"

func (b *linuxBackend) targets() []string {
	var t []string
	if b.gnome {
		t = append(t, "gnome")
	}
	if b.kde != "" {
		t = append(t, "kde")
	}
	return t
}

func (b *linuxBackend) Get() (Settings, error) {
	svcs := map[string]Settings{}
	for _, t := range b.targets() {
		var s Settings
		var err error
		if t == "gnome" {
			s, err = b.getGnome()
		} else {
			s, err = b.getKDE()
		}
		if err != nil {
			return Settings{}, err
		}
		svcs[t] = s
	}
	return summarize(svcs, b.targets()), nil
}

func (b *linuxBackend) Set(s Settings) error {
	var errs []error
	for _, t := range b.targets() {
		v := s
		if s.Services != nil {
			var ok bool
			if v, ok = s.Services[t]; !ok {
				continue
			}
		}
		if t == "gnome" {
			errs = append(errs, b.setGnome(v))
		} else {
			errs = append(errs, b.setKDE(v))
		}
	}
	return errors.Join(errs...)
}

// gsettings prints strings as GVariant text: 'value'.
func unquoteGV(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		s = s[1 : len(s)-1]
		s = strings.NewReplacer(`\'`, `'`, `\\`, `\`).Replace(s)
	}
	return s
}

func quoteGV(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func (b *linuxBackend) getGnome() (Settings, error) {
	mode, err := b.run("gsettings", "get", gnomeSchema, "mode")
	if err != nil {
		return Settings{}, err
	}
	url, err := b.run("gsettings", "get", gnomeSchema, "autoconfig-url")
	if err != nil {
		return Settings{}, err
	}
	s := Settings{Raw: unquoteGV(mode), AutoConfigURL: unquoteGV(url), Flags: TypeDirect}
	switch s.Raw {
	case "auto":
		s.Flags |= TypeAutoURL
	case "manual":
		s.Flags |= TypeProxy
	}
	return s, nil
}

func (b *linuxBackend) setGnome(s Settings) error {
	mode := s.Raw
	if mode == "" {
		switch {
		case s.Flags&TypeAutoURL != 0:
			mode = "auto"
		case s.Flags&TypeProxy != 0:
			mode = "manual"
		default:
			mode = "none"
		}
	}
	if _, err := b.run("gsettings", "set", gnomeSchema, "autoconfig-url", quoteGV(s.AutoConfigURL)); err != nil {
		return err
	}
	_, err := b.run("gsettings", "set", gnomeSchema, "mode", quoteGV(mode))
	return err
}

// KDE ProxyType: 0 none, 1 manual, 2 PAC URL, 3 WPAD, 4 environment.
func (b *linuxBackend) kread(key string) (string, error) {
	out, err := b.run("kreadconfig"+b.kde, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key)
	return strings.TrimSpace(out), err
}

func (b *linuxBackend) kwrite(key, value string) error {
	_, err := b.run("kwriteconfig"+b.kde, "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, value)
	return err
}

func (b *linuxBackend) getKDE() (Settings, error) {
	typ, err := b.kread("ProxyType")
	if err != nil {
		return Settings{}, err
	}
	url, err := b.kread("Proxy Config Script")
	if err != nil {
		return Settings{}, err
	}
	if typ == "" {
		typ = "0"
	}
	s := Settings{Raw: typ, AutoConfigURL: url, Flags: TypeDirect}
	switch typ {
	case "1", "4":
		s.Flags |= TypeProxy
	case "2":
		s.Flags |= TypeAutoURL
	case "3":
		s.Flags |= TypeAutoDetect
	}
	return s, nil
}

func (b *linuxBackend) setKDE(s Settings) error {
	typ := s.Raw
	if typ == "" {
		switch {
		case s.Flags&TypeAutoURL != 0:
			typ = "2"
		case s.Flags&TypeProxy != 0:
			typ = "1"
		case s.Flags&TypeAutoDetect != 0:
			typ = "3"
		default:
			typ = "0"
		}
	}
	if err := b.kwrite("Proxy Config Script", s.AutoConfigURL); err != nil {
		return err
	}
	if err := b.kwrite("ProxyType", typ); err != nil {
		return err
	}
	// Tell running KDE apps to reload (best effort).
	_, _ = b.run("dbus-send", "--session", "--type=signal", "/KIO/Scheduler",
		"org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:")
	return nil
}
