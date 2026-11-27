// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package routing decides per connection whether traffic goes through the
// tunnel, directly (e.g. Iranian sites, which are often slower or blocked
// for foreign IPs) or is blocked, and computes TUN route tables that leave
// direct address ranges outside the VPN.
//
// Rules, one per line, first match wins; "#" starts a comment:
//
//	direct suffix:ir           # *.ir and ir
//	direct domain:aparat.com   # exactly aparat.com
//	direct suffix:aparat.com   # aparat.com and its subdomains
//	direct keyword:digikala    # host contains "digikala"
//	direct geoip:ir            # destination IP in Iran's address space
//	direct cidr:192.168.0.0/16
//	block  suffix:doubleclick.net
//	proxy  suffix:google.com
//	default proxy              # when nothing matches (default: proxy)
//
// Domain rules only apply when the host name is known (SOCKS5 mode, or when
// the client sends names). IP rules apply to IP literals and, if
// ResolveForIPRules is set, to resolved names. In TUN mode only IP rules can
// be enforced, through the route table (see TUNRoutes).
package routing

import (
	"bufio"
	_ "embed"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Action is what to do with a connection.
type Action uint8

const (
	Proxy Action = iota
	Direct
	Block
)

func (a Action) String() string {
	switch a {
	case Direct:
		return "direct"
	case Block:
		return "block"
	}
	return "proxy"
}

// ParseAction parses "proxy", "direct" or "block".
func ParseAction(s string) (Action, error) {
	switch strings.ToLower(s) {
	case "proxy", "tunnel", "warp":
		return Proxy, nil
	case "direct", "bypass":
		return Direct, nil
	case "block", "reject":
		return Block, nil
	}
	return Proxy, fmt.Errorf("unknown action %q", s)
}

//go:embed data/geoip-ir.txt
var geoipIR string

// GeoIP returns the embedded prefixes of a country ("ir").
func GeoIP(cc string) ([]netip.Prefix, error) {
	switch strings.ToLower(cc) {
	case "ir":
		return parsePrefixList(geoipIR)
	case "private", "lan":
		return privatePrefixes(), nil
	}
	return nil, fmt.Errorf("no geoip data for %q", cc)
}

func parsePrefixList(text string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func privatePrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
		"169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "fc00::/7", "fe80::/10", "::1/128", "ff00::/8"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

type domainRule struct {
	kind  string // domain, suffix, keyword
	value string
	act   Action
}

type ipRule struct {
	set *prefixSet
	act Action
	src string
}

// Router evaluates rules. The zero value proxies everything.
type Router struct {
	domains []domainRule
	ips     []ipRule
	def     Action
	// ResolveForIPRules: resolve names that matched no domain rule and apply
	// IP rules to the result. Off by default: resolving every name locally
	// reveals all queried names to the local network / ISP.
	ResolveForIPRules bool
	text              string
}

// DefaultRulesIR: Iranian sites direct, private networks direct, rest via WARP.
const DefaultRulesIR = `# Rahyab default rules (Iran)
direct cidr:10.0.0.0/8
direct cidr:172.16.0.0/12
direct cidr:192.168.0.0/16
direct cidr:127.0.0.0/8
direct cidr:169.254.0.0/16
direct cidr:fc00::/7
direct cidr:fe80::/10
direct suffix:ir
direct suffix:aparat.com
direct suffix:digikala.com
direct suffix:snapp.ir
direct suffix:divar.ir
direct suffix:filimo.com
direct suffix:namava.ir
direct suffix:telewebion.com
direct suffix:shaparak.ir
direct suffix:cafebazaar.ir
direct suffix:myket.ir
direct suffix:arvancloud.ir
direct suffix:arvancdn.ir
direct suffix:balad.ir
direct suffix:torob.com
direct suffix:snappfood.ir
direct suffix:tapsi.ir
direct suffix:eitaa.com
direct suffix:rubika.ir
direct suffix:bale.ai
direct geoip:ir
default proxy
`

// Parse builds a router from rule text.
func Parse(text string) (*Router, error) {
	r := &Router{def: Proxy, text: text}
	sc := bufio.NewScanner(strings.NewReader(text))
	ln := 0
	for sc.Scan() {
		ln++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("rules line %d: want \"<action> <matcher>\"", ln)
		}
		if f[0] == "default" {
			a, err := ParseAction(f[1])
			if err != nil {
				return nil, fmt.Errorf("rules line %d: %w", ln, err)
			}
			r.def = a
			continue
		}
		act, err := ParseAction(f[0])
		if err != nil {
			return nil, fmt.Errorf("rules line %d: %w", ln, err)
		}
		kind, val, ok := strings.Cut(f[1], ":")
		if !ok || val == "" {
			return nil, fmt.Errorf("rules line %d: matcher must be kind:value", ln)
		}
		kind = strings.ToLower(kind)
		switch kind {
		case "domain", "suffix", "keyword":
			r.domains = append(r.domains, domainRule{kind, strings.ToLower(strings.Trim(val, ".")), act})
		case "cidr", "ip":
			p, err := parsePrefixOrAddr(val)
			if err != nil {
				return nil, fmt.Errorf("rules line %d: %w", ln, err)
			}
			r.addIPs([]netip.Prefix{p}, act, f[1])
		case "geoip":
			ps, err := GeoIP(val)
			if err != nil {
				return nil, fmt.Errorf("rules line %d: %w", ln, err)
			}
			r.addIPs(ps, act, f[1])
		default:
			return nil, fmt.Errorf("rules line %d: unknown matcher %q", ln, kind)
		}
	}
	return r, sc.Err()
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// consecutive IP rules with the same action are merged into one set
func (r *Router) addIPs(ps []netip.Prefix, act Action, src string) {
	if n := len(r.ips); n > 0 && r.ips[n-1].act == act {
		r.ips[n-1].set.add(ps...)
		r.ips[n-1].src += "," + src
		return
	}
	s := &prefixSet{}
	s.add(ps...)
	r.ips = append(r.ips, ipRule{set: s, act: act, src: src})
}

// Text returns the source rules.
func (r *Router) Text() string { return r.text }

// Default returns the default action.
func (r *Router) Default() Action { return r.def }

// MatchDomain applies domain rules; ok is false if none matched.
func (r *Router) MatchDomain(host string) (Action, bool) {
	if r == nil {
		return Proxy, false
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range r.domains {
		switch d.kind {
		case "domain":
			if h == d.value {
				return d.act, true
			}
		case "suffix":
			if h == d.value || strings.HasSuffix(h, "."+d.value) {
				return d.act, true
			}
		case "keyword":
			if strings.Contains(h, d.value) {
				return d.act, true
			}
		}
	}
	return Proxy, false
}

// MatchIP applies IP rules; ok is false if none matched.
func (r *Router) MatchIP(ip netip.Addr) (Action, bool) {
	if r == nil {
		return Proxy, false
	}
	ip = ip.Unmap()
	for _, x := range r.ips {
		if x.set.contains(ip) {
			return x.act, true
		}
	}
	return Proxy, false
}

// HasIPRules reports whether any IP rule exists.
func (r *Router) HasIPRules() bool { return r != nil && len(r.ips) > 0 }

// Decide returns the action for a host (name or IP literal). Rules are
// checked in their own type order: domain rules for names, IP rules for
// addresses; then the default.
func (r *Router) Decide(host string) Action {
	if r == nil {
		return Proxy
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if a, ok := r.MatchIP(ip); ok {
			return a
		}
		return r.def
	}
	if a, ok := r.MatchDomain(host); ok {
		return a
	}
	return r.def
}

// DirectPrefixes returns all prefixes of IP rules whose action is Direct
// and that are not shadowed by an earlier rule of another action (exact
// shadowing is not computed; earlier non-direct rules win at runtime in
// SOCKS mode, and in TUN mode they are kept inside the tunnel by
// subtracting them).
func (r *Router) DirectPrefixes() (direct, keep []netip.Prefix) {
	if r == nil {
		return nil, nil
	}
	for _, x := range r.ips {
		if x.act == Direct {
			direct = append(direct, x.set.prefixes()...)
		} else {
			keep = append(keep, x.set.prefixes()...)
		}
	}
	return direct, keep
}

// prefixSet is a sorted list of non-overlapping ranges for fast lookups.
type prefixSet struct {
	v4, v6 []addrRange
	raw    []netip.Prefix
	dirty  bool
}

type addrRange struct{ lo, hi netip.Addr }

func (s *prefixSet) add(ps ...netip.Prefix) {
	s.raw = append(s.raw, ps...)
	s.dirty = true
}

func (s *prefixSet) build() {
	if !s.dirty {
		return
	}
	s.v4, s.v6 = nil, nil
	for _, p := range s.raw {
		r := addrRange{p.Masked().Addr(), lastAddr(p)}
		if p.Addr().Is4() {
			s.v4 = append(s.v4, r)
		} else {
			s.v6 = append(s.v6, r)
		}
	}
	s.v4, s.v6 = mergeRanges(s.v4), mergeRanges(s.v6)
	s.dirty = false
}

func (s *prefixSet) prefixes() []netip.Prefix {
	s.build()
	var out []netip.Prefix
	for _, r := range append(append([]addrRange{}, s.v4...), s.v6...) {
		out = append(out, rangeToPrefixes(r.lo, r.hi)...)
	}
	return out
}

func (s *prefixSet) contains(ip netip.Addr) bool {
	s.build()
	list := s.v6
	if ip.Is4() {
		list = s.v4
	}
	i := sort.Search(len(list), func(i int) bool { return list[i].hi.Compare(ip) >= 0 })
	return i < len(list) && list[i].lo.Compare(ip) <= 0
}

func mergeRanges(rs []addrRange) []addrRange {
	if len(rs) == 0 {
		return nil
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].lo.Less(rs[j].lo) })
	out := []addrRange{rs[0]}
	for _, r := range rs[1:] {
		last := &out[len(out)-1]
		if next := last.hi.Next(); r.lo.Compare(last.hi) <= 0 || (next.IsValid() && r.lo == next) {
			if r.hi.Compare(last.hi) > 0 {
				last.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for k := 0; k < 8; k++ {
			if i*8+k >= bits {
				b[i] |= 0x80 >> k
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
