// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build darwin

package netid

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os/exec"
	"slices"
	"strings"
)

func current(skip []string) (Network, error) {
	out, err := exec.Command("/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		return Network{}, err
	}
	n, err := parseRouteGet(strings.NewReader(string(out)))
	if err != nil {
		return n, err
	}
	if slices.Contains(skip, n.Interface) {
		return Network{}, errors.New("default route is our own adapter")
	}
	hw := ""
	if i, err := net.InterfaceByName(n.Interface); err == nil {
		hw = i.HardwareAddr.String()
	}
	n.ID = Hash(n.Interface, n.Gateway, hw)
	return n, nil
}

// parseRouteGet reads the output of "route -n get default".
func parseRouteGet(r io.Reader) (Network, error) {
	var n Network
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "gateway":
			n.Gateway = strings.TrimSpace(v)
		case "interface":
			n.Interface = strings.TrimSpace(v)
		}
	}
	if n.Interface == "" {
		return n, errors.New("no default route")
	}
	return n, nil
}
