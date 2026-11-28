// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package sysproxy points the per-user system proxy at Rahyab's PAC and puts
// it back exactly as it was: WinINET on Windows, GNOME (gsettings) and KDE
// (kioslaverc) on Linux, every network service (networksetup) on macOS.
//
// Before changing anything the current settings are saved to a file. Restore
// runs on disconnect, on quit, on logoff and — if Rahyab crashed — on the next
// start. Restore only writes the old values back if the PAC is still ours, so
// a change the user made meanwhile is never overwritten. Even without a
// restore, a dead Rahyab means an unreachable PAC, which Windows treats as
// "connect directly" (Windows, GNOME, KDE and macOS all fall back that way).
package sysproxy

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Settings is the LAN proxy configuration.
type Settings struct {
	Flags         uint32 `json:"flags"` // PROXY_TYPE_* bits
	ProxyServer   string `json:"proxy_server,omitempty"`
	ProxyBypass   string `json:"proxy_bypass,omitempty"`
	AutoConfigURL string `json:"auto_config_url,omitempty"`
	// Raw is the platform's own mode value (GNOME "manual", KDE "4"...),
	// kept so that restoring writes back exactly what was there.
	Raw string `json:"raw,omitempty"`
	// Services holds per-target settings where one machine has several
	// (macOS network services, GNOME and KDE side by side). The top-level
	// fields then summarise them. Set without Services applies the
	// top-level fields to every target.
	Services map[string]Settings `json:"services,omitempty"`
}

// summarize fills the top-level fields from the targets: the first one
// using a PAC, else the first one.
func summarize(svcs map[string]Settings, order []string) Settings {
	out := Settings{Services: svcs}
	for i, k := range order {
		v := svcs[k]
		if i == 0 || v.Flags&TypeAutoURL != 0 {
			out.Flags, out.AutoConfigURL = v.Flags, v.AutoConfigURL
			if v.Flags&TypeAutoURL != 0 {
				break
			}
		}
	}
	return out
}

// runner runs a command and returns its standard output (replaced in tests).
type runner func(name string, args ...string) (string, error)

// WinINET PROXY_TYPE_* flags.
const (
	TypeDirect     = 0x1
	TypeProxy      = 0x2
	TypeAutoURL    = 0x4
	TypeAutoDetect = 0x8
)

// ErrUnsupported is returned on platforms without an implementation.
var ErrUnsupported = errors.New("system proxy is not supported on this platform")

// Manager applies and restores the system proxy.
type Manager struct {
	// BackupPath stores the settings found before Apply.
	BackupPath string
	sys        backend
}

type backend interface {
	Get() (Settings, error)
	Set(Settings) error
}

type backup struct {
	Saved   Settings `json:"saved"`
	Applied string   `json:"applied"` // our AutoConfigURL prefix
}

// New returns a Manager for the platform proxy.
func New(dataDir string) *Manager {
	return &Manager{BackupPath: filepath.Join(dataDir, "sysproxy-backup.json"), sys: platform()}
}

// Supported reports whether this platform has a system proxy implementation.
func (m *Manager) Supported() bool { return m.sys != nil }

// ourPrefix identifies a PAC served by Rahyab regardless of port/cache-buster.
func ourPrefix(pacURL string) string {
	if i := strings.Index(pacURL, "/proxy.pac"); i >= 0 {
		return pacURL[:i] + "/proxy.pac"
	}
	return pacURL
}

func isOurs(s Settings, prefix string) bool {
	return prefix != "" && s.Flags&TypeAutoURL != 0 && strings.HasPrefix(s.AutoConfigURL, prefix)
}

// Apply saves the current settings (unless a backup from an earlier,
// unrestored run exists — that one holds the user's real settings) and
// switches to pacURL.
func (m *Manager) Apply(pacURL string) error {
	if m.sys == nil {
		return ErrUnsupported
	}
	cur, err := m.sys.Get()
	if err != nil {
		return err
	}
	b, haveOld := m.load()
	if !haveOld || !isOurs(cur, b.Applied) {
		b.Saved = cur
	}
	b.Applied = ourPrefix(pacURL)
	if err := m.save(b); err != nil {
		return err
	}
	return m.sys.Set(Settings{
		Flags:         TypeDirect | TypeAutoURL,
		AutoConfigURL: pacURL,
		// Keep the manual proxy fields so restore is a no-op for them.
		ProxyServer: cur.ProxyServer,
		ProxyBypass: cur.ProxyBypass,
	})
}

// Restore puts back the saved settings if the PAC is still ours, then drops
// the backup. It is safe to call when nothing was applied.
func (m *Manager) Restore() error {
	if m.sys == nil {
		return nil
	}
	b, ok := m.load()
	if !ok {
		return nil
	}
	cur, err := m.sys.Get()
	if err != nil {
		return err
	}
	if isOurs(cur, b.Applied) {
		if err := m.sys.Set(b.Saved); err != nil {
			return err
		}
	}
	return os.Remove(m.BackupPath)
}

// Pending reports whether a backup exists (Rahyab did not restore last time).
func (m *Manager) Pending() bool {
	_, ok := m.load()
	return ok
}

func (m *Manager) load() (backup, bool) {
	var b backup
	data, err := os.ReadFile(m.BackupPath)
	if err != nil || json.Unmarshal(data, &b) != nil {
		return backup{}, false
	}
	return b, true
}

func (m *Manager) save(b backup) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.BackupPath), 0o700); err != nil {
		return err
	}
	tmp := m.BackupPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.BackupPath)
}
