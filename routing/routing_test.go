// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package routing

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestDefaultRulesIR(t *testing.T) {
	r, err := Parse(DefaultRulesIR)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]Action{
		"www.digikala.com": Direct, "digikala.com": Direct, "shaparak.ir": Direct, "WWW.ARAPAT.IR.": Direct,
		"google.com": Proxy, "notdigikala.com": Proxy, "192.168.1.10": Direct,
		"2.144.0.1": Direct, // Iranian space (MCI)
		"8.8.8.8":   Proxy, "[2001:4860::8888]": Proxy,
	}
	for h, want := range cases {
		if got := r.Decide(h); got != want {
			t.Errorf("%s: %v want %v", h, got, want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, bad := range []string{"direct", "fly suffix:ir", "direct nope:x", "direct cidr:1.2.3", "direct geoip:zz", "default maybe"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	r, err := Parse("block keyword:ads # comment\n\nproxy domain:x.ir\ndirect suffix:ir\ndefault direct")
	if err != nil {
		t.Fatal(err)
	}
	if r.Decide("x.ir") != Proxy || r.Decide("y.ir") != Direct || r.Decide("myads.com") != Block || r.Decide("a.com") != Direct {
		t.Fatal("first match / default")
	}
}

func TestRangeToPrefixes(t *testing.T) {
	ps := rangeToPrefixes(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.6"))
	want := []string{"10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"}
	if len(ps) != len(want) {
		t.Fatal(ps)
	}
	for i := range ps {
		if ps[i].String() != want[i] {
			t.Fatal(ps)
		}
	}
	if p := rangeToPrefixes(netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")); len(p) != 1 || p[0].Bits() != 0 {
		t.Fatal(p)
	}
}

func TestTUNRoutesComplement(t *testing.T) {
	r, _ := Parse("direct cidr:10.0.0.0/8\nproxy cidr:10.1.0.0/16\ndirect cidr:2001:db8::/32")
	v4, v6 := TUNRoutes(r, RouteOptions{Exclude: []netip.Prefix{netip.MustParsePrefix("162.159.198.1/32")}})
	in := func(list []netip.Prefix, s string) bool {
		a := netip.MustParseAddr(s)
		for _, p := range list {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for addr, want := range map[string]bool{"10.2.3.4": false, "10.1.2.3": true, "8.8.8.8": true, "162.159.198.1": false, "162.159.198.2": true, "0.0.0.0": true, "255.255.255.255": true} {
		if in(v4, addr) != want {
			t.Errorf("%s in routes = %v", addr, !want)
		}
	}
	if in(v6, "2001:db8::1") || !in(v6, "2606:4700::1") {
		t.Error("v6 routes")
	}
	ir, _ := Parse(DefaultRulesIR)
	full4, full6 := TUNRoutes(ir, RouteOptions{})
	small4, small6 := TUNRoutes(ir, RouteOptions{MaxRoutes: 600})
	t.Logf("IR routes: v4=%d v6=%d, MaxRoutes=600 -> v4=%d v6=%d", len(full4), len(full6), len(small4), len(small6))
	if len(small4)+len(small6) > 600 || in(small4, "2.144.0.1") || !in(small4, "1.1.1.1") {
		t.Error("MaxRoutes")
	}
	if in(full4, "2.144.0.1") || !in(full4, "1.1.1.1") {
		t.Error("IR complement")
	}
}

type fakeDialer struct{ name string }

func (f fakeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, errors.New(f.name)
}

func TestDialer(t *testing.T) {
	r, _ := Parse(DefaultRulesIR + "\nblock suffix:bad.example")
	d := &Dialer{Router: r, Proxy: fakeDialer{"proxy"}, Direct: fakeDialer{"direct"}}
	for addr, want := range map[string]string{"divar.ir:443": "direct", "github.com:443": "proxy", "2.176.1.1:53": "direct"} {
		if _, err := d.DialContext(context.Background(), "tcp", addr); err == nil || err.Error() != want {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// block rule after "default" line is still a rule (default only sets fallback)
	if _, err := d.DialContext(context.Background(), "tcp", "x.bad.example:80"); !errors.Is(err, ErrBlocked) {
		t.Errorf("block: %v", err)
	}
}
