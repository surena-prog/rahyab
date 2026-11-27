// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package rivals finds other censorship-circumvention tools that are running
// and would fight with Rahyab: two packet manglers undo each other's tricks,
// two VPNs fight over routes, two proxies over the system proxy setting.
//
// It only reads process names (never command lines or windows) and only
// reports; stopping someone else's program is the user's decision. The idea
// comes from Shroudly (MIT); the list and code are Rahyab's.
package rivals

import (
	"sort"
	"strings"
)

// Kind tells the user what kind of conflict to expect.
type Kind string

const (
	// DPI tools rewrite the same packets Rahyab shapes (GoodbyeDPI, zapret).
	DPI Kind = "dpi"
	// VPN tools own routes / a TUN adapter; conflicts in TUN mode.
	VPN Kind = "vpn"
	// Proxy tools set the system proxy; conflicts in proxy mode.
	Proxy Kind = "proxy"
)

// Rival is one detected program.
type Rival struct {
	Name    string `json:"name"` // display name
	Kind    Kind   `json:"kind"`
	Process string `json:"process"` // matched process name
}

type sig struct {
	name, kind string
	procs      []string // lower-case names without .exe; "prefix*" allowed
}

var sigs = []sig{
	{"GoodbyeDPI", "dpi", []string{"goodbyedpi"}},
	{"zapret / winws", "dpi", []string{"winws", "winws2", "nfqws", "nfqws2", "tpws"}},
	{"ByeDPI", "dpi", []string{"ciadpi", "byedpi", "byedpi*"}},
	{"SpoofDPI", "dpi", []string{"spoofdpi", "spoof-dpi"}},
	{"Shroudly", "dpi", []string{"shroudly", "shroudly*"}},
	{"PowerTunnel", "dpi", []string{"powertunnel"}},
	{"Cloudflare WARP", "vpn", []string{"warp-svc", "cloudflare warp"}},
	{"WireGuard", "vpn", []string{"wireguard"}},
	{"OpenVPN", "vpn", []string{"openvpn", "openvpn-gui", "openvpnconnect"}},
	{"Psiphon", "vpn", []string{"psiphon3", "psiphon", "psiphon-tunnel-core"}},
	{"Lantern", "vpn", []string{"lantern"}},
	{"Hiddify", "vpn", []string{"hiddify", "hiddifycli", "hiddify*"}},
	{"NekoRay / NekoBox", "vpn", []string{"nekoray", "nekobox", "nekobox_core", "nekoray_core"}},
	{"Windscribe", "vpn", []string{"windscribe", "windscribeservice"}},
	{"Proton VPN", "vpn", []string{"protonvpn", "protonvpn.client", "protonvpnservice"}},
	{"v2rayN", "proxy", []string{"v2rayn"}},
	{"Xray / V2Ray", "proxy", []string{"xray", "v2ray", "wv2ray"}},
	{"sing-box", "proxy", []string{"sing-box"}},
	{"Clash", "proxy", []string{"clash", "clash-verge", "clash-meta", "mihomo", "verge-mihomo", "clash*"}},
	{"Tor", "proxy", []string{"tor"}},
	{"Shadowsocks", "proxy", []string{"shadowsocks", "sslocal", "ss-local"}},
}

// Match classifies process names. self lists our own process names to skip.
func Match(processes []string, self ...string) []Rival {
	skip := map[string]bool{}
	for _, s := range self {
		skip[norm(s)] = true
	}
	seen := map[string]bool{}
	var out []Rival
	for _, p := range processes {
		n := norm(p)
		if n == "" || skip[n] {
			continue
		}
		for _, s := range sigs {
			if seen[s.name] || !matchAny(n, s.procs) {
				continue
			}
			seen[s.name] = true
			out = append(out, Rival{Name: s.name, Kind: Kind(s.kind), Process: p})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func norm(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		p = p[i+1:]
	}
	return strings.TrimSuffix(p, ".exe")
}

func matchAny(n string, pats []string) bool {
	for _, p := range pats {
		if pre, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(n, pre) {
				return true
			}
		} else if n == p {
			return true
		}
	}
	return false
}

// Detect lists running rivals.
func Detect(self ...string) ([]Rival, error) {
	procs, err := processNames()
	if err != nil {
		return nil, err
	}
	return Match(procs, self...), nil
}
