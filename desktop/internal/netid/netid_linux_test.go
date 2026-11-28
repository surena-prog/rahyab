// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package netid

import (
	"strings"
	"testing"
)

func TestParseRoutes(t *testing.T) {
	const tbl = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"rahyab0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"rahyab0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n"
	n, err := parseRoutes(strings.NewReader(tbl), []string{"rahyab0"})
	if err != nil || n.Interface != "eth0" || n.Gateway != "10.0.0.1" {
		t.Fatalf("%+v %v", n, err)
	}
	if _, err := parseRoutes(strings.NewReader(tbl[:strings.Index(tbl, "wlan0")]), nil); err == nil {
		t.Fatal("expected error")
	}
}
