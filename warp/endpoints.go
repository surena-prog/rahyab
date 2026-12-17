// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package warp

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"net/netip"
	"strconv"
	"sync"
)

// Transport is how the WARP tunnel is carried.
type Transport string

const (
	MasqueH3  Transport = "masque-h3" // CONNECT-IP over HTTP/3 (QUIC, UDP)
	MasqueH2  Transport = "masque-h2" // CONNECT-IP over HTTP/2 (TLS, TCP)
	WireGuard Transport = "wireguard" // WireGuard (UDP)
)

// ParseTransport accepts the canonical names and short aliases.
func ParseTransport(s string) (Transport, error) {
	switch s {
	case "masque-h3", "h3", "masque", "quic":
		return MasqueH3, nil
	case "masque-h2", "h2", "tls":
		return MasqueH2, nil
	case "wireguard", "wg":
		return WireGuard, nil
	}
	return "", fmt.Errorf("unknown transport %q", s)
}

// UDP reports whether the transport uses UDP.
func (t Transport) UDP() bool { return t != MasqueH2 }

// Candidate endpoint space. Cloudflare changes this over time; everything
// here is a starting point for the scanner, never a hard-coded single choice.
var (
	MasqueIPv4   = []string{"162.159.198.1", "162.159.198.2"}
	MasquePorts  = []uint16{443, 500, 1701, 4500, 4443, 8443}
	MasqueH2IPv4 = []string{"162.159.198.2"}

	WireGuardPrefixes = []string{
		"162.159.192.0/24", "162.159.193.0/24", "162.159.195.0/24", "162.159.204.0/24",
		"188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
	}
	WireGuardPorts = []uint16{
		500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942,
		943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180,
		1387, 1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233,
		4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
	}
)

// DefaultEndpoints lists the well-known endpoints of a transport.
func DefaultEndpoints(t Transport) []netip.AddrPort {
	var out []netip.AddrPort
	switch t {
	case MasqueH3:
		for _, port := range MasquePorts {
			for _, ip := range MasqueIPv4 {
				out = append(out, netip.AddrPortFrom(netip.MustParseAddr(ip), port))
			}
		}
	case MasqueH2:
		for _, ip := range MasqueH2IPv4 {
			out = append(out, netip.AddrPortFrom(netip.MustParseAddr(ip), 443))
		}
	case WireGuard:
		for _, port := range []uint16{2408, 500, 1701, 4500} {
			for i := 1; i <= 10; i++ {
				out = append(out, netip.AddrPortFrom(netip.AddrFrom4([4]byte{162, 159, 192, byte(i)}), port))
			}
		}
	}
	return out
}

// RandomWireGuardEndpoints samples n distinct endpoints from the WireGuard
// prefixes × ports space (for the scanner).
func RandomWireGuardEndpoints(n int) []netip.AddrPort {
	if n <= 0 {
		return nil
	}
	// Every configured prefix is /24, so there are 254 usable addresses
	// per prefix and one candidate for each configured port.
	maxEndpoints := len(WireGuardPrefixes) * 254 * len(WireGuardPorts)
	if n > maxEndpoints {
		n = maxEndpoints
	}
	prefixes := make([]netip.Prefix, 0, len(WireGuardPrefixes))
	for _, p := range WireGuardPrefixes {
		prefixes = append(prefixes, netip.MustParsePrefix(p))
	}
	seen := map[netip.AddrPort]bool{}
	out := make([]netip.AddrPort, 0, n)
	for tries := 0; len(out) < n && tries < n*20; tries++ {
		p := prefixes[randN(len(prefixes))]
		base := p.Addr().As4()
		host := uint32(randN(1<<(32-p.Bits())-2) + 1)
		v := binary.BigEndian.Uint32(base[:]) | host
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], v)
		ap := netip.AddrPortFrom(netip.AddrFrom4(a), WireGuardPorts[randN(len(WireGuardPorts))])
		if !seen[ap] {
			seen[ap] = true
			out = append(out, ap)
		}
	}
	return out
}

// ParseEndpoint parses "ip:port" or a bare IP with a default port.
func ParseEndpoint(s string, defPort uint16) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q: %w", s, err)
	}
	return netip.AddrPortFrom(a, defPort), nil
}

// Rotator hands out endpoints round-robin so that consecutive tests never
// reuse the endpoint of the previous one (a DPI may remember a flow that
// was allowed and bias the next test).
type Rotator struct {
	mu   sync.Mutex
	list []netip.AddrPort
	next int
}

// NewRotator creates a rotator over list.
func NewRotator(list []netip.AddrPort) *Rotator { return &Rotator{list: list} }

// Next returns the next endpoint.
func (r *Rotator) Next() netip.AddrPort {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.list) == 0 {
		return netip.AddrPort{}
	}
	ap := r.list[r.next%len(r.list)]
	r.next++
	return ap
}

// Len returns the number of endpoints.
func (r *Rotator) Len() int { return len(r.list) }

func randN(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// FormatEndpoints is a helper for logs.
func FormatEndpoints(eps []netip.AddrPort) []string {
	out := make([]string, len(eps))
	for i, e := range eps {
		out[i] = e.Addr().String() + ":" + strconv.Itoa(int(e.Port()))
	}
	return out
}
