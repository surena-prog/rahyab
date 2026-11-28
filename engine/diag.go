// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package engine

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/rahyab/rahyab-core/blobs"
	"github.com/rahyab/rahyab-core/dnsx"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/warp"
)

// Check is one diagnostic probe.
type Check struct {
	Name    string `json:"name"`
	Target  string `json:"target"`
	OK      bool   `json:"ok"`
	Ms      int64  `json:"ms,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Verdict string `json:"verdict,omitempty"` // human hint: dns_poisoned, reset, timeout, ...
}

// Report is a shareable network diagnosis. It contains no keys or tokens.
type Report struct {
	Time       time.Time             `json:"time"`
	Core       string                `json:"core"`
	OS         string                `json:"os"`
	Network    string                `json:"network"`
	Catalog    int64                 `json:"catalog_version"`
	Caps       strategy.Capabilities `json:"caps"`
	Registered map[string]bool       `json:"registered"`
	Checks     []Check               `json:"checks"`
	Best       []string              `json:"best_strategies,omitempty"`
	Summary    []string              `json:"summary"`
}

// CoreVersion is reported in diagnostics.
var CoreVersion = "0.1.0-dev"

// Iranian resolvers answer blocked names with addresses in 10.10.34.0/24.
var poisonNet = netip.MustParsePrefix("10.10.34.0/24")

func verdict(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "reset"):
		return "reset"
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return "timeout"
	case strings.Contains(s, "refused"):
		return "refused"
	case strings.Contains(s, "unreachable"):
		return "unreachable"
	case strings.Contains(s, "EOF"):
		return "closed"
	}
	return "error"
}

// Diagnose runs quick, non-invasive probes that help explain why WARP does
// not work on a network: DNS poisoning, TCP/TLS resets on 443, UDP/QUIC
// reachability, WireGuard handshakes. Takes about 10 seconds.
func (e *Engine) Diagnose(ctx context.Context) Report {
	acct := e.Account()
	r := Report{
		Time: time.Now().UTC(), Core: CoreVersion, OS: runtime.GOOS + "/" + runtime.GOARCH,
		Network: e.network(), Catalog: e.CatalogVersion(), Caps: e.caps,
		Registered: map[string]bool{
			"masque":    acct.Masque != nil && acct.Masque.Enrolled,
			"wireguard": acct.WireGuard != nil && acct.WireGuard.PeerPublicKey != "",
		},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	add := func(c Check) {
		mu.Lock()
		r.Checks = append(r.Checks, c)
		mu.Unlock()
	}
	run := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	d := e.cfg.Dialer

	for _, host := range []string{warp.DefaultAPIHost, "engage.cloudflareclient.com", "www.cloudflare.com"} {
		run(func() {
			start := time.Now()
			addrs, err := d.Resolver().LookupNetIP(ctx, "ip", host)
			c := Check{Name: "dns", Target: host, Ms: time.Since(start).Milliseconds(), OK: err == nil && len(addrs) > 0}
			if err != nil {
				c.Detail, c.Verdict = err.Error(), verdict(err)
			} else {
				var list []string
				for _, a := range addrs {
					list = append(list, a.String())
					if poisonNet.Contains(a.Unmap()) || dnsx.Bogus(a.Unmap()) {
						c.OK, c.Verdict = false, "dns_poisoned"
					}
				}
				c.Detail = strings.Join(list, ",")
			}
			add(c)
		})
	}

	// DNS-over-HTTPS only: shows whether the core can still resolve when the
	// network's DNS is poisoned.
	run(func() {
		start := time.Now()
		doh := &dnsx.Resolver{Dialer: d, NoSys: true, Timeout: 8 * time.Second}
		addrs, err := doh.LookupNetIP(ctx, "ip", warp.DefaultAPIHost)
		c := Check{Name: "doh", Target: warp.DefaultAPIHost, Ms: time.Since(start).Milliseconds(), OK: err == nil}
		if err != nil {
			c.Detail, c.Verdict = err.Error(), verdict(err)
		} else {
			var list []string
			for _, a := range addrs {
				list = append(list, a.String())
			}
			c.Detail = strings.Join(list, ",")
		}
		add(c)
	})

	tlsProbe := func(name, addr, sni string, alpn []string) {
		run(func() {
			start := time.Now()
			c := Check{Name: name, Target: addr + " sni=" + sni}
			raw, err := d.DialTCP(ctx, addr)
			if err != nil {
				c.Detail, c.Verdict = err.Error(), verdict(err)
				add(c)
				return
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(6 * time.Second))
			tc := tls.Client(raw, &tls.Config{ServerName: sni, NextProtos: alpn, InsecureSkipVerify: true})
			err = tc.HandshakeContext(ctx)
			c.Ms = time.Since(start).Milliseconds()
			// The MASQUE endpoint demands a client certificate: a TLS alert
			// after the server's flight still proves the path is open.
			if err == nil || strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "alert") {
				c.OK = true
				if err != nil {
					c.Detail = "server answered: " + err.Error()
				}
			} else {
				c.Detail, c.Verdict = err.Error(), verdict(err)
			}
			add(c)
		})
	}
	tlsProbe("tls_api", net.JoinHostPort(warp.DefaultAPIFallbackIPs[0], "443"), warp.DefaultAPIHost, []string{"http/1.1"})
	tlsProbe("tls_masque_h2", "162.159.198.2:443", warp.MasqueSNI, []string{"h2"})

	for _, ep := range []string{"162.159.198.1:443", "162.159.198.2:443", "162.159.198.1:4500"} {
		run(func() {
			c := Check{Name: "quic", Target: ep}
			start := time.Now()
			ok, err := quicProbe(ctx, e, ep)
			c.Ms, c.OK = time.Since(start).Milliseconds(), ok
			if err != nil {
				c.Detail, c.Verdict = err.Error(), verdict(err)
			}
			add(c)
		})
	}

	if r.Registered["wireguard"] {
		for _, s := range []string{"162.159.192.1:2408", "162.159.193.10:500", "188.114.96.1:4500"} {
			ep, _ := netip.ParseAddrPort(s)
			run(func() {
				// Two flows: the edge ignores some flows of a device regardless
				// of censorship, so one silent probe proves little.
				res := probePair(ctx, d, acct.WireGuard, ep, nil, 3*time.Second)
				c := Check{Name: "wireguard", Target: s, OK: res.Err == nil, Ms: res.RTT.Milliseconds()}
				if res.Err != nil {
					c.Detail, c.Verdict = res.Err.Error(), verdict(res.Err)
				}
				add(c)
			})
		}
	}
	wg.Wait()
	r.Best = e.store.Best(r.Network)
	if len(r.Best) > 5 {
		r.Best = r.Best[:5]
	}
	r.Summary = summarize(r.Checks)
	return r
}

// quicProbe sends one QUIC Initial and waits for any long-header answer.
func quicProbe(ctx context.Context, e *Engine, ep string) (bool, error) {
	ap, err := netip.ParseAddrPort(ep)
	if err != nil {
		return false, err
	}
	src, err := blobs.Parse("quic@" + warp.MasqueSNI)
	if err != nil {
		return false, err
	}
	addr := net.UDPAddrFromAddrPort(ap)
	conn, err := e.cfg.Dialer.ListenUDP(ctx, addr.IP)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	buf := make([]byte, 2048)
	for i := 0; i < 2; i++ {
		if _, err := conn.WriteToUDP(src.Next(), addr); err != nil {
			return false, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		n, _, err := conn.ReadFromUDP(buf)
		if err == nil && n > 0 && buf[0]&0x80 != 0 {
			return true, nil
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
	}
	return false, fmt.Errorf("no QUIC answer (timeout)")
}

func summarize(cs []Check) []string {
	count := map[string][2]int{}
	poisoned, resets := false, false
	for _, c := range cs {
		v := count[c.Name]
		v[1]++
		if c.OK {
			v[0]++
		}
		count[c.Name] = v
		poisoned = poisoned || c.Verdict == "dns_poisoned"
		resets = resets || c.Verdict == "reset"
	}
	var out []string
	if poisoned {
		out = append(out, "DNS is poisoned: the core resolves with DNS-over-HTTPS and fixed API IPs instead; use 1.1.1.1 inside the tunnel.")
	}
	if v := count["doh"]; v[1] > 0 && v[0] == 0 {
		out = append(out, "DNS-over-HTTPS resolvers are blocked too: registration relies on the built-in API addresses.")
	}
	if v := count["quic"]; v[1] > 0 && v[0] == 0 {
		out = append(out, "UDP/QUIC to WARP is blocked: prefer masque-h2 strategies.")
	} else if v[0] > 0 {
		out = append(out, "QUIC reaches WARP: masque-h3 strategies are worth scanning.")
	}
	if v := count["tls_masque_h2"]; v[1] > 0 && v[0] == 0 {
		if resets {
			out = append(out, "TLS to the MASQUE endpoint is reset (SNI-based DPI): use tlsrec/split/oob strategies.")
		} else {
			out = append(out, "TLS to the MASQUE endpoint fails: the IP may be blocked.")
		}
	}
	if v := count["wireguard"]; v[1] > 0 && v[0] == 0 {
		out = append(out, "No WireGuard handshake: WireGuard is likely fingerprinted; try decoy strategies or MASQUE.")
	}
	if v := count["tls_api"]; v[1] > 0 && v[0] == 0 {
		out = append(out, "The WARP API is not reachable directly: registration will try desync plans.")
	}
	if len(out) == 0 {
		out = append(out, "No blocking detected by the quick probes.")
	}
	return out
}
