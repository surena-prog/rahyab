// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package autostart

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// XDG autostart entry (GNOME, KDE, Xfce, Cinnamon, MATE, LXQt...).
func entryPath() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "autostart", "rahyab.desktop"), nil
}

// quote applies the Desktop Entry Exec quoting rule, then the general
// string escaping (so a literal "$" ends up as \\$ in the file).
func quote(s string) string {
	q := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`).Replace(s)
	return `"` + strings.ReplaceAll(q, `\`, `\\`) + `"`
}

func entry() (string, error) {
	exe, err := executable()
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(exe, "\n\r") {
		return "", errors.New("autostart: bad executable path")
	}
	return fmt.Sprintf("[Desktop Entry]\nType=Application\nName=Rahyab\nComment=WARP with anti-censorship techniques\nExec=%s %s\nIcon=rahyab\nTerminal=false\nX-GNOME-Autostart-enabled=true\n", quote(exe), Arg), nil
}

// Enabled reports whether the autostart entry starts this executable.
func Enabled() bool {
	p, err := entryPath()
	if err != nil {
		return false
	}
	have, err := os.ReadFile(p)
	want, werr := entry()
	return err == nil && werr == nil && string(have) == want
}

// Set adds or removes the autostart entry.
func Set(on bool) error {
	p, err := entryPath()
	if err != nil {
		return err
	}
	if !on {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	e, err := entry()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(e), 0o644)
}
