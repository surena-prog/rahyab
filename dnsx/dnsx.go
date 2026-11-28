// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package dnsx resolves names on filtered networks.
//
// In Iran the network's resolvers answer blocked names with block-page or
// private addresses (10.10.34.x), and plain DNS to foreign resolvers is
// intercepted. dnsx asks the system resolver and several DNS-over-HTTPS
// resolvers at once (connected by IP, certificate verified for the
// resolver's name, sockets protected from the VPN), refuses bogus answers,
// and returns the first good one. The resolver that answered first is
// tried first next time.
//
// Ideas (resolver set, racing order, refusing block-page answers) follow
// Shroudly (MIT, see NOTICE); the code is independent.
package dnsx

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/netx"
)

// Server is one DNS-over-HTTPS resolver.
type Server struct {
	Name string       // for logs
	Host string       // TLS name (certificate is verified against it)
	Path string       // default "/dns-query"
	IPs  []netip.Addr // addresses to connect to (no bootstrap DNS needed)
	Port uint16       // default 443
}

func mustAddrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, a := range s {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

// DefaultServers are well-known public DoH resolvers reachable by IP.
var DefaultServers = []Server{
	{Name: "cloudflare", Host: "cloudflare-dns.com", IPs: mustAddrs("1.1.1.1", "1.0.0.1", "162.159.36.1", "162.159.46.1", "104.16.248.249", "104.16.249.249")},
	{Name: "google", Host: "dns.google", IPs: mustAddrs("8.8.8.8", "8.8.4.4")},
	{Name: "quad9", Host: "dns.quad9.net", IPs: mustAddrs("9.9.9.9", "149.112.112.112")},
	{Name: "adguard", Host: "unfiltered.adguard-dns.com", IPs: mustAddrs("94.140.14.140", "94.140.14.141")},
	{Name: "opendns", Host: "doh.opendns.com", IPs: mustAddrs("208.67.222.222", "208.67.220.220")},
	{Name: "dns.sb", Host: "doh.dns.sb", IPs: mustAddrs("185.222.222.222", "45.11.45.11")},
	{Name: "mullvad", Host: "dns.mullvad.net", IPs: mustAddrs("194.242.2.2")},
}

// refused are answers no real public service has: special-purpose ranges
// used by block pages and DNS poisoning (Iran answers with 10.10.34.x).
var refused = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
		"::/127", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Bogus reports whether a is never a valid public answer.
func Bogus(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	for _, p := range refused {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ErrPoisoned means every answer was refused.
var ErrPoisoned = errors.New("dnsx: only bogus answers (DNS poisoning)")

// Resolver resolves names with the system resolver and DoH in parallel.
// The zero value is usable; configure before first use.
type Resolver struct {
	Dialer  *netx.Dialer
	Servers []Server        // nil = DefaultServers
	NoSys   bool            // do not ask the system resolver
	TCP     *desync.TCPPlan // optional ClientHello desync for DoH connections
	Refuse  []netip.Prefix  // extra refused answers (e.g. known block pages)
	Timeout time.Duration   // whole lookup, default 8s
	Logf    func(string, ...any)
	// RootCAs verifies resolver certificates (nil = system roots; tests).
	RootCAs *x509.CertPool
	// Stagger between starting DoH endpoints, default 250ms.
	Stagger time.Duration

	mu      sync.Mutex
	clients map[string]*http.Client
	cache   map[string]cacheEntry
	best    string // key of the endpoint that answered last
}

type cacheEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

type endpoint struct {
	srv Server
	ip  netip.Addr
}

func (e endpoint) port() uint16 {
	if e.srv.Port == 0 {
		return 443
	}
	return e.srv.Port
}

func (e endpoint) key() string { return e.srv.Host + "@" + netip.AddrPortFrom(e.ip, e.port()).String() }

func (r *Resolver) logf(f string, a ...any) {
	if r.Logf != nil {
		r.Logf(f, a...)
	}
}

// endpoints interleaves providers (first address of each, then the
// second...) so that one blocked provider does not hold up the race; the
// previous winner goes first.
func (r *Resolver) endpoints() []endpoint {
	servers := r.Servers
	if servers == nil {
		servers = DefaultServers
	}
	var out []endpoint
	for i := 0; ; i++ {
		added := false
		for _, s := range servers {
			if i < len(s.IPs) {
				out = append(out, endpoint{srv: s, ip: s.IPs[i]})
				added = true
			}
		}
		if !added {
			break
		}
	}
	r.mu.Lock()
	best := r.best
	r.mu.Unlock()
	if best != "" {
		if i := slices.IndexFunc(out, func(e endpoint) bool { return e.key() == best }); i > 0 {
			e := out[i]
			out = append([]endpoint{e}, slices.Delete(out, i, i+1)...)
		}
	}
	return out
}

func (r *Resolver) refuse(a netip.Addr) bool {
	if Bogus(a.Unmap()) {
		return true
	}
	for _, p := range r.Refuse {
		if p.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

func (r *Resolver) filter(in []netip.Addr) []netip.Addr {
	out := in[:0:0]
	for _, a := range in {
		if !r.refuse(a) {
			out = append(out, a.Unmap())
		}
	}
	return out
}

type answer struct {
	from  string
	addrs []netip.Addr
	ttl   time.Duration
	err   error
}

// LookupNetIP resolves host. network is "ip", "ip4" or "ip6".
func (r *Resolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	ck := network + "|" + host
	r.mu.Lock()
	if c, ok := r.cache[ck]; ok && time.Now().Before(c.expires) {
		r.mu.Unlock()
		return slices.Clone(c.addrs), nil
	}
	r.mu.Unlock()

	timeout := r.Timeout
	if timeout == 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	eps := r.endpoints()
	results := make(chan answer, len(eps)+1)
	pending := 0
	if !r.NoSys {
		pending++
		go func() {
			res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
				nd := &net.Dialer{Timeout: 4 * time.Second, Control: r.Dialer.Control}
				return nd.DialContext(ctx, n, a)
			}}
			addrs, err := res.LookupNetIP(ctx, network, host)
			results <- answer{from: "system", addrs: addrs, ttl: time.Minute, err: err}
		}()
	}
	stagger := r.Stagger
	if stagger == 0 {
		stagger = 250 * time.Millisecond
	}
	tick := time.NewTimer(0)
	defer tick.Stop()
	next := 0
	var errs []error
	var poisoned bool
	for pending > 0 || next < len(eps) {
		var tc <-chan time.Time
		if next < len(eps) {
			tc = tick.C
		}
		select {
		case <-ctx.Done():
			errs = append(errs, ctx.Err())
			return nil, r.fail(host, poisoned, errs)
		case <-tc:
			ep := eps[next]
			next++
			pending++
			go func() {
				addrs, ttl, err := r.doh(ctx, ep, network, host)
				results <- answer{from: ep.key(), addrs: addrs, ttl: ttl, err: err}
			}()
			tick.Reset(stagger)
		case a := <-results:
			pending--
			if a.err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", a.from, a.err))
				if next < len(eps) { // a slot freed up: start the next now
					if !tick.Stop() {
						select {
						case <-tick.C:
						default:
						}
					}
					tick.Reset(0)
				}
				continue
			}
			good := r.filter(a.addrs)
			if len(good) == 0 {
				if len(a.addrs) > 0 {
					poisoned = true
					r.logf("dns: %s answered %s with %v (refused)", a.from, host, a.addrs)
				}
				errs = append(errs, fmt.Errorf("%s: no usable answer", a.from))
				continue
			}
			ttl := min(max(a.ttl, time.Minute), 10*time.Minute)
			r.mu.Lock()
			if r.cache == nil {
				r.cache = map[string]cacheEntry{}
			}
			r.cache[ck] = cacheEntry{addrs: good, expires: time.Now().Add(ttl)}
			if a.from != "system" {
				r.best = a.from
			}
			r.mu.Unlock()
			r.logf("dns: %s -> %v (%s)", host, good, a.from)
			return slices.Clone(good), nil
		}
	}
	return nil, r.fail(host, poisoned, errs)
}

func (r *Resolver) fail(host string, poisoned bool, errs []error) error {
	if poisoned {
		return fmt.Errorf("%s: %w", host, ErrPoisoned)
	}
	return fmt.Errorf("dnsx: %s: %w", host, errors.Join(errs...))
}

// client returns the (cached) HTTP client for one DoH endpoint.
func (r *Resolver) client(ep endpoint) *http.Client {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.clients[ep.key()]; ok {
		return c
	}
	if r.clients == nil {
		r.clients = map[string]*http.Client{}
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			raw, err := r.Dialer.DialTCP(ctx, netip.AddrPortFrom(ep.ip, ep.port()).String())
			if err != nil {
				return nil, err
			}
			tc := tls.Client(desync.Wrap(raw, r.TCP), &tls.Config{
				ServerName: ep.srv.Host, NextProtos: []string{"h2", "http/1.1"},
				MinVersion: tls.VersionTLS12, RootCAs: r.RootCAs,
			})
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return tc, nil
		},
	}
	c := &http.Client{Transport: tr}
	r.clients[ep.key()] = c
	return c
}

// doh asks one endpoint for A and/or AAAA records.
func (r *Resolver) doh(ctx context.Context, ep endpoint, network, host string) ([]netip.Addr, time.Duration, error) {
	var types []dnsmessage.Type
	switch network {
	case "ip4":
		types = []dnsmessage.Type{dnsmessage.TypeA}
	case "ip6":
		types = []dnsmessage.Type{dnsmessage.TypeAAAA}
	default:
		types = []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	}
	type res struct {
		addrs []netip.Addr
		ttl   time.Duration
		err   error
	}
	ch := make(chan res, len(types))
	for _, t := range types {
		go func() {
			a, ttl, err := r.query(ctx, ep, host, t)
			ch <- res{a, ttl, err}
		}()
	}
	var addrs []netip.Addr
	var ttl time.Duration
	var errs []error
	for range types {
		x := <-ch
		if x.err != nil {
			errs = append(errs, x.err)
			continue
		}
		addrs = append(addrs, x.addrs...)
		if ttl == 0 || (x.ttl > 0 && x.ttl < ttl) {
			ttl = x.ttl
		}
	}
	if len(errs) == len(types) {
		return nil, 0, errors.Join(errs...)
	}
	// A v4 answer is enough even when AAAA failed.
	return addrs, ttl, nil
}

const maxDoHBody = 64 << 10

func (r *Resolver) query(ctx context.Context, ep endpoint, host string, t dnsmessage.Type) ([]netip.Addr, time.Duration, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, 0, err
	}
	// RFC 8484: ID 0 for cacheability.
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: t, Class: dnsmessage.ClassINET}},
	}
	q, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}
	path := ep.srv.Path
	if path == "" {
		path = "/dns-query"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+ep.srv.Host+path, bytes.NewReader(q))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.client(ep).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoHBody))
	if err != nil {
		return nil, 0, err
	}
	return parseAnswer(body, t)
}

// parseAnswer extracts addresses of type t (following no CNAMEs: recursive
// resolvers include the target records in the answer section).
func parseAnswer(b []byte, t dnsmessage.Type) ([]netip.Addr, time.Duration, error) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil {
		return nil, 0, err
	}
	if h.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, fmt.Errorf("rcode %v", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, err
	}
	var out []netip.Addr
	var ttl uint32
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		switch {
		case rh.Type == dnsmessage.TypeA && t == dnsmessage.TypeA:
			a, err := p.AResource()
			if err != nil {
				return nil, 0, err
			}
			out = append(out, netip.AddrFrom4(a.A))
		case rh.Type == dnsmessage.TypeAAAA && t == dnsmessage.TypeAAAA:
			a, err := p.AAAAResource()
			if err != nil {
				return nil, 0, err
			}
			out = append(out, netip.AddrFrom16(a.AAAA))
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, err
			}
			continue
		}
		if ttl == 0 || rh.TTL < ttl {
			ttl = rh.TTL
		}
	}
	return out, time.Duration(ttl) * time.Second, nil
}

// DialContext connects to address ("host:port"), resolving host with r and
// trying the addresses in turn (IPv4 first). network is "tcp" or "udp".
func (r *Resolver) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		switch {
		case a.Is4() && !b.Is4():
			return -1
		case !a.Is4() && b.Is4():
			return 1
		}
		return 0
	})
	var errs []error
	for _, a := range addrs {
		c, err := r.Dialer.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// CloseIdle closes idle DoH connections (call when the network changes).
func (r *Resolver) CloseIdle() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.clients {
		c.CloseIdleConnections()
	}
	r.cache = nil
}
