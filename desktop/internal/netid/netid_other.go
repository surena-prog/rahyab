// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !windows && !linux && !darwin

package netid

import (
	"errors"
	"net"
	"slices"
)

func current(skip []string) (Network, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return Network{}, err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || slices.Contains(skip, i.Name) {
			continue
		}
		addrs, _ := i.Addrs()
		if len(addrs) == 0 {
			continue
		}
		return Network{ID: Hash(i.Name, i.HardwareAddr.String()), Interface: i.Name}, nil
	}
	return Network{}, errors.New("no network")
}
