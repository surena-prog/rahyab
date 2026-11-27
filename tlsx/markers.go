// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tlsx

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Marker is a position inside a payload, using the zapret2 marker language:
//
//	N        absolute offset (N >= 0)
//	-N       offset from the end; -1 is the last byte
//	base[+-N] relative to a logical position:
//	          method, host, endhost, sld, endsld, midsld, sniext, extlen
//
// Example list: "1,midsld,sniext+1,endhost-2,-10".
type Marker struct {
	Base   string // "" for absolute markers
	Offset int
}

var markerBases = map[string]bool{
	"method": true, "host": true, "endhost": true, "sld": true,
	"endsld": true, "midsld": true, "sniext": true, "extlen": true,
}

func (m Marker) String() string {
	switch {
	case m.Base == "":
		return strconv.Itoa(m.Offset)
	case m.Offset > 0:
		return m.Base + "+" + strconv.Itoa(m.Offset)
	case m.Offset < 0:
		return m.Base + strconv.Itoa(m.Offset)
	}
	return m.Base
}

// ParseMarker parses a single marker.
func ParseMarker(s string) (Marker, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Marker{}, fmt.Errorf("empty marker")
	}
	if n, err := strconv.Atoi(s); err == nil {
		return Marker{Offset: n}, nil
	}
	base, off := s, 0
	if i := strings.IndexAny(s, "+-"); i > 0 {
		n, err := strconv.Atoi(s[i:])
		if err != nil {
			return Marker{}, fmt.Errorf("marker %q: bad offset", s)
		}
		base, off = s[:i], n
	}
	if !markerBases[base] {
		return Marker{}, fmt.Errorf("marker %q: unknown base %q", s, base)
	}
	return Marker{Base: base, Offset: off}, nil
}

// ParseMarkers parses a comma separated list.
func ParseMarkers(s string) ([]Marker, error) {
	var out []Marker
	for _, part := range strings.Split(s, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		m, err := ParseMarker(part)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty marker list")
	}
	return out, nil
}

// FormatMarkers is the inverse of ParseMarkers.
func FormatMarkers(ms []Marker) string {
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = m.String()
	}
	return strings.Join(parts, ",")
}

// Layout holds the logical positions of a payload used to resolve markers.
type Layout struct {
	Len    int
	Method int
	Host   int
	EndHst int
	SNIExt int
	ExtLen int
	host   string
}

// LayoutOf builds the layout of a TLS ClientHello or an HTTP request.
// Unknown positions are -1.
func LayoutOf(payload []byte) Layout {
	l := Layout{Len: len(payload), Method: -1, Host: -1, EndHst: -1, SNIExt: -1, ExtLen: -1}
	if ch, err := ParseClientHello(payload); err == nil {
		l.Host, l.EndHst, l.host = ch.HostOff, ch.HostEnd, ch.Host
		l.SNIExt, l.ExtLen = ch.SNIExtOff, ch.ExtLenOff
		return l
	}
	if m, h, e, host, ok := parseHTTP(payload); ok {
		l.Method, l.Host, l.EndHst, l.host = m, h, e, host
	}
	return l
}

// sld returns the second-level domain offsets (start, end) or -1.
func (l Layout) sld() (int, int) {
	if l.Host < 0 || l.host == "" {
		return -1, -1
	}
	host := strings.TrimSuffix(l.host, ".")
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return l.Host, l.Host + len(host)
	}
	end := len(host) - len(labels[len(labels)-1]) - 1
	start := end - len(labels[len(labels)-2])
	return l.Host + start, l.Host + end
}

// Resolve converts the marker into an absolute offset. ok is false when the
// base is not present in this payload.
func (l Layout) Resolve(m Marker) (int, bool) {
	var base int
	switch m.Base {
	case "":
		if m.Offset < 0 {
			return l.Len + m.Offset, true
		}
		return m.Offset, true
	case "method":
		base = l.Method
	case "host":
		base = l.Host
	case "endhost":
		base = l.EndHst
	case "sniext":
		base = l.SNIExt
	case "extlen":
		base = l.ExtLen
	case "sld":
		base, _ = l.sld()
	case "endsld":
		_, base = l.sld()
	case "midsld":
		s, e := l.sld()
		if s >= 0 {
			base = s + (e-s)/2
		} else {
			base = -1
		}
	}
	if base < 0 {
		return 0, false
	}
	return base + m.Offset, true
}

// ResolveAll returns the sorted unique offsets strictly inside (0, len).
func (l Layout) ResolveAll(ms []Marker) []int {
	seen := make(map[int]struct{}, len(ms))
	out := make([]int, 0, len(ms))
	for _, m := range ms {
		off, ok := l.Resolve(m)
		if !ok || off <= 0 || off >= l.Len {
			continue
		}
		if _, dup := seen[off]; dup {
			continue
		}
		seen[off] = struct{}{}
		out = append(out, off)
	}
	sort.Ints(out)
	return out
}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
	[]byte("OPTIONS "), []byte("CONNECT "), []byte("DELETE "), []byte("PATCH "),
}

func parseHTTP(b []byte) (method, host, end int, name string, ok bool) {
	method = -1
	for i := 0; i < 3 && i < len(b); i++ {
		for _, m := range httpMethods {
			if bytes.HasPrefix(b[i:], m) {
				method = i
				break
			}
		}
		if method >= 0 {
			break
		}
	}
	if method < 0 {
		return
	}
	idx := bytes.Index(bytes.ToLower(b), []byte("\nhost:"))
	if idx < 0 {
		return method, -1, -1, "", true
	}
	p := idx + len("\nhost:")
	for p < len(b) && (b[p] == ' ' || b[p] == '\t') {
		p++
	}
	e := p
	for e < len(b) && b[e] != '\r' && b[e] != '\n' && b[e] != ':' {
		e++
	}
	return method, p, e, string(b[p:e]), true
}
