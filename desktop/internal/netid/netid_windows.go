// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build windows

package netid

import (
	"errors"
	"slices"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func current(skip []string) (Network, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return Network{}, err
	}
	best := Network{}
	bestMetric := ^uint32(0)
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength != 0 || r.Loopback {
			continue
		}
		ifc, err := r.InterfaceLUID.Interface()
		if err != nil || ifc.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		alias := ifc.Alias()
		if slices.Contains(skip, alias) {
			continue
		}
		metric := r.Metric
		if ip, err := r.InterfaceLUID.IPInterface(windows.AF_INET); err == nil {
			metric += ip.Metric
		}
		if metric < bestMetric {
			bestMetric = metric
			gw := r.NextHop.Addr()
			best = Network{Interface: alias}
			if gw.IsValid() {
				best.Gateway = gw.String()
			}
			best.ID = Hash(alias, best.Gateway, ifc.Description())
		}
	}
	if best.Interface == "" {
		return best, errors.New("no default route")
	}
	return best, nil
}
