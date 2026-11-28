// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build darwin

package netid

import (
	"strings"
	"testing"
)

func TestParseRouteGet(t *testing.T) {
	out := "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING>\n"
	n, err := parseRouteGet(strings.NewReader(out))
	if err != nil || n.Interface != "en0" || n.Gateway != "192.168.1.1" {
		t.Fatalf("%+v %v", n, err)
	}
}
