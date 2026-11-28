// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build darwin

package sysproxy

import (
	"errors"
	"fmt"
	"strings"
)

const networksetup = "/usr/sbin/networksetup"

// macOS keeps proxy settings per network service (Wi-Fi, Ethernet...); all
// enabled services are switched so a change of network keeps working.
func platform() backend { return &darwinBackend{run: execRun} }

type darwinBackend struct{ run runner }

func (b *darwinBackend) services() ([]string, error) {
	out, err := b.run(networksetup, "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var svcs []string
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		// First line is a notice; "*" marks disabled services.
		if i == 0 && strings.Contains(line, "asterisk") || line == "" || strings.HasPrefix(line, "*") {
			continue
		}
		svcs = append(svcs, line)
	}
	if len(svcs) == 0 {
		return nil, errors.New("no network services")
	}
	return svcs, nil
}

func (b *darwinBackend) Get() (Settings, error) {
	names, err := b.services()
	if err != nil {
		return Settings{}, err
	}
	svcs := map[string]Settings{}
	for _, n := range names {
		out, err := b.run(networksetup, "-getautoproxyurl", n)
		if err != nil {
			return Settings{}, err
		}
		s := Settings{Flags: TypeDirect}
		for _, line := range strings.Split(out, "\n") {
			k, v, _ := strings.Cut(line, ":")
			v = strings.TrimSpace(v)
			switch strings.TrimSpace(k) {
			case "URL":
				if v != "(null)" {
					s.AutoConfigURL = v
				}
			case "Enabled":
				if v == "Yes" {
					s.Flags |= TypeAutoURL
				}
			}
		}
		svcs[n] = s
	}
	return summarize(svcs, names), nil
}

func (b *darwinBackend) Set(s Settings) error {
	names, err := b.services()
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range names {
		v := s
		if s.Services != nil {
			var ok bool
			if v, ok = s.Services[n]; !ok {
				continue
			}
		}
		if v.AutoConfigURL != "" {
			if _, err := b.run(networksetup, "-setautoproxyurl", n, v.AutoConfigURL); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		state := "off"
		if v.Flags&TypeAutoURL != 0 && v.AutoConfigURL != "" {
			state = "on"
		}
		if _, err := b.run(networksetup, "-setautoproxystate", n, state); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n, err))
		}
	}
	return errors.Join(errs...)
}
