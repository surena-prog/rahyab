// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package routing

import (
	"math/bits"
	"net/netip"
)

// rangeToPrefixes splits [lo, hi] into the minimal list of CIDR prefixes.
func rangeToPrefixes(lo, hi netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	total := lo.BitLen()
	for lo.IsValid() && lo.Compare(hi) <= 0 {
		// largest block aligned at lo
		size := total - trailingZeros(lo)
		for size < total {
			p := netip.PrefixFrom(lo, size)
			if lastAddr(p).Compare(hi) <= 0 {
				break
			}
			size++
		}
		p := netip.PrefixFrom(lo, size)
		out = append(out, p)
		last := lastAddr(p)
		if last == hi {
			break
		}
		lo = last.Next()
	}
	return out
}

func trailingZeros(a netip.Addr) int {
	b := a.AsSlice()
	n := 0
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == 0 {
			n += 8
			continue
		}
		n += bits.TrailingZeros8(b[i])
		break
	}
	return n
}

// subtract returns rs minus cut (both sorted, merged).
func subtract(rs, cut []addrRange) []addrRange {
	var out []addrRange
	j := 0
	for _, r := range rs {
		lo := r.lo
		for j < len(cut) && cut[j].hi.Less(lo) {
			j++
		}
		k := j
		done := false
		for k < len(cut) && cut[k].lo.Compare(r.hi) <= 0 {
			c := cut[k]
			if c.lo.Compare(lo) > 0 {
				out = append(out, addrRange{lo, c.lo.Prev()})
			}
			if c.hi.Compare(r.hi) >= 0 {
				done = true
				break
			}
			lo = c.hi.Next()
			k++
		}
		if !done && lo.Compare(r.hi) <= 0 {
			out = append(out, addrRange{lo, r.hi})
		}
	}
	return out
}

// RouteOptions tune TUNRoutes.
type RouteOptions struct {
	// Exclude: extra prefixes to keep outside the tunnel (e.g. the WARP
	// endpoint when sockets cannot be protected).
	Exclude []netip.Prefix
	// MinDirectBits drops direct IPv4 ranges smaller than this prefix
	// length (e.g. 20 = ignore direct ranges smaller than /20) to keep the
	// route table small; those addresses then go through the tunnel, which
	// is safe (just not optimal). 0 = keep all.
	MinDirectBits int
	// MinDirectBits6 is the same for IPv6 (e.g. 32).
	MinDirectBits6 int
	// MaxRoutes, if set, picks the finest MinDirectBits / MinDirectBits6
	// that keep the total route count within the limit (Android handles a
	// few hundred routes well; thousands slow down establish()).
	MaxRoutes int
	// NoIPv6 returns no IPv6 routes (IPv6 then bypasses the VPN only if the
	// platform allows it; on Android add "::/0" to block IPv6 leaks).
	NoIPv6 bool
}

// TUNRoutes returns the routes to install in the TUN (Android
// VpnService.Builder.addRoute, Windows route table): the whole address space
// minus the direct ranges, so traffic to direct ranges never enters the
// tunnel. Use it with platforms lacking "exclude route" support.
func TUNRoutes(r *Router, o RouteOptions) (v4, v6 []netip.Prefix) {
	if o.MaxRoutes > 0 {
		max4, max6 := o.MaxRoutes*2/3, o.MaxRoutes-o.MaxRoutes*2/3
		o.MaxRoutes = 0
		for b := 24; b >= 4; b-- {
			o.MinDirectBits = b
			if v4, _ = tunRoutes(r, o, true); len(v4) <= max4 {
				break
			}
		}
		for b := 48; b >= 8 && !o.NoIPv6; b -= 2 {
			o.MinDirectBits6 = b
			if _, v6 = tunRoutes(r, o, false); len(v6) <= max6 {
				break
			}
		}
		return v4, v6
	}
	v4, _ = tunRoutes(r, o, true)
	_, v6 = tunRoutes(r, o, false)
	return v4, v6
}

func tunRoutes(r *Router, o RouteOptions, want4 bool) (v4, v6 []netip.Prefix) {
	direct, keep := r.DirectPrefixes()
	var d4, d6, k4, k6 []addrRange
	add := func(p netip.Prefix, a, b *[]addrRange) {
		rg := addrRange{p.Masked().Addr(), lastAddr(p)}
		if p.Addr().Is4() {
			*a = append(*a, rg)
		} else {
			*b = append(*b, rg)
		}
	}
	for _, p := range direct {
		if p.Addr().Is4() && o.MinDirectBits > 0 && p.Bits() > o.MinDirectBits {
			continue
		}
		if p.Addr().Is6() && o.MinDirectBits6 > 0 && p.Bits() > o.MinDirectBits6 {
			continue
		}
		add(p, &d4, &d6)
	}
	for _, p := range o.Exclude {
		add(p, &d4, &d6)
	}
	for _, p := range keep {
		add(p, &k4, &k6)
	}
	d4 = subtract(mergeRanges(d4), mergeRanges(k4))
	d6 = subtract(mergeRanges(d6), mergeRanges(k6))
	all4 := []addrRange{{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")}}
	all6 := []addrRange{{netip.IPv6Unspecified(), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")}}
	if want4 {
		for _, rg := range subtract(all4, d4) {
			v4 = append(v4, rangeToPrefixes(rg.lo, rg.hi)...)
		}
		return v4, nil
	}
	if !o.NoIPv6 {
		for _, rg := range subtract(all6, d6) {
			v6 = append(v6, rangeToPrefixes(rg.lo, rg.hi)...)
		}
	}
	return v4, v6
}
