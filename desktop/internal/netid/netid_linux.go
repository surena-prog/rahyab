// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package netid

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

func current(skip []string) (Network, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return Network{}, err
	}
	defer f.Close()
	n, err := parseRoutes(f, skip)
	if err != nil {
		return n, err
	}
	// The router's MAC tells two "192.168.1.1" networks apart.
	n.ID = Hash(n.Interface, n.Gateway, gatewayMAC(n.Gateway))
	return n, nil
}

// parseRoutes picks the IPv4 default route with the lowest metric.
func parseRoutes(r io.Reader, skip []string) (Network, error) {
	best, bestMetric := Network{}, int64(-1)
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" || slices.Contains(skip, f[0]) {
			continue
		}
		flags, _ := strconv.ParseUint(f[3], 16, 32)
		if flags&0x1 == 0 { // RTF_UP
			continue
		}
		metric, _ := strconv.ParseInt(f[6], 10, 64)
		if bestMetric >= 0 && metric >= bestMetric {
			continue
		}
		bestMetric = metric
		best = Network{Interface: f[0]}
		if gw, err := hex.DecodeString(f[2]); err == nil && len(gw) == 4 && flags&0x2 != 0 { // RTF_GATEWAY
			var a [4]byte
			binary.LittleEndian.PutUint32(a[:], binary.BigEndian.Uint32(gw))
			best.Gateway = netip.AddrFrom4(a).String()
		}
	}
	if best.Interface == "" {
		return best, errors.New("no default route")
	}
	return best, nil
}

func gatewayMAC(gw string) string {
	if gw == "" {
		return ""
	}
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 4 && f[0] == gw {
			return f[3]
		}
	}
	return ""
}
