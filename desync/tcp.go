// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package desync implements DPI desynchronization techniques that work from
// ordinary sockets (no root, no raw packets): they only change how the first
// payload of a connection (the TLS ClientHello) is cut into TCP segments and
// TLS records, which bytes leave with a short TTL, and which decoy datagrams
// precede a UDP flow.
//
// Techniques that need to forge packets (fake TCP segments with bad
// checksums / sequence numbers, seqovl, IP fragmentation, ...) live in the
// rawengine package and require root/admin.
package desync

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rahyab/rahyab-core/blobs"
	"github.com/rahyab/rahyab-core/tlsx"
)

// Range is an inclusive integer range.
type Range struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// DurRange is an inclusive duration range.
type DurRange struct {
	Min time.Duration `json:"min"`
	Max time.Duration `json:"max"`
}

func (r DurRange) pick() time.Duration {
	if r.Max <= r.Min {
		return r.Min
	}
	return r.Min + time.Duration(blobs.RandInt(0, int(r.Max-r.Min)))
}

// OOB inserts one urgent ("out of band") byte at a marker.
type OOB struct {
	At   tlsx.Marker `json:"at"`
	Byte byte        `json:"byte"`
}

// TCPPlan describes how the first payload of a TCP connection is sent.
// Steps are applied in this order: TLS record fragmentation, then TCP
// segmentation (markers, random chunks, OOB point), then per-segment tricks
// (low TTL for the first segment, OOB byte, delays).
type TCPPlan struct {
	// TLSRec fragments the ClientHello into several TLS records at these markers.
	TLSRec []tlsx.Marker `json:"tlsrec,omitempty"`
	// TLSRecRandom fragments into records of random size (like Xray "fragment").
	TLSRecRandom *Range `json:"tlsrec_random,omitempty"`
	// Split cuts the payload into TCP segments at these markers (multisplit).
	Split []tlsx.Marker `json:"split,omitempty"`
	// Chunk cuts the payload into TCP segments of random size.
	Chunk *Range `json:"chunk,omitempty"`
	// Disorder sends the first segment with a short TTL so it dies before the
	// DPI/server; the kernel retransmits it after the remaining segments.
	Disorder    bool `json:"disorder,omitempty"`
	DisorderTTL int  `json:"disorder_ttl,omitempty"` // default 1
	// OOB inserts an urgent byte that the server's TCP stack drops.
	OOB *OOB `json:"oob,omitempty"`
	// Delay between segments. Default 1ms when there is more than one segment.
	Delay *DurRange `json:"delay,omitempty"`
	// Payload selects which first payload is modified: "tls" (default), "http", "any".
	Payload string `json:"payload,omitempty"`
}

// Empty reports whether the plan changes nothing.
func (p *TCPPlan) Empty() bool {
	return p == nil || (len(p.TLSRec) == 0 && p.TLSRecRandom == nil && len(p.Split) == 0 &&
		p.Chunk == nil && p.OOB == nil && !p.Disorder)
}

// NeedsTTL reports whether the plan needs to change the socket TTL.
func (p *TCPPlan) NeedsTTL() bool { return p != nil && p.Disorder }

// NeedsOOB reports whether the plan sends urgent data.
func (p *TCPPlan) NeedsOOB() bool { return p != nil && p.OOB != nil }

// Validate checks numeric parameters.
func (p *TCPPlan) Validate() error {
	if p == nil {
		return nil
	}
	for _, r := range []*Range{p.TLSRecRandom, p.Chunk} {
		if r != nil && (r.Min <= 0 || r.Max < r.Min || r.Max > 16000) {
			return fmt.Errorf("bad size range %d-%d", r.Min, r.Max)
		}
	}
	if p.DisorderTTL < 0 || p.DisorderTTL > 64 {
		return fmt.Errorf("bad disorder ttl %d", p.DisorderTTL)
	}
	if p.Delay != nil && (p.Delay.Min < 0 || p.Delay.Max < p.Delay.Min || p.Delay.Max > 2*time.Second) {
		return errors.New("bad delay")
	}
	switch p.Payload {
	case "", "tls", "http", "any":
	default:
		return fmt.Errorf("bad payload type %q", p.Payload)
	}
	return nil
}

// Segment is one write of a prepared payload.
type Segment struct {
	Start, End int
	LowTTL     bool // send with the disorder TTL
	OOB        bool // append the OOB byte and send with MSG_OOB
}

// Matches reports whether the plan applies to this first payload.
func (p *TCPPlan) Matches(b []byte) bool {
	switch p.Payload {
	case "any":
		return len(b) > 0
	case "http":
		l := tlsx.LayoutOf(b)
		return l.Method >= 0
	default:
		return len(b) > 5 && b[0] == tlsx.ContentTypeHandshake && tlsx.IsClientHello(b)
	}
}

// Prepare computes the bytes to send and how to cut them. It is pure and
// deterministic except for the random ranges.
func (p *TCPPlan) Prepare(payload []byte) ([]byte, []Segment) {
	layout := tlsx.LayoutOf(payload)
	data := payload
	mapOff := func(o int) int { return o }

	if (len(p.TLSRec) > 0 || p.TLSRecRandom != nil) && len(payload) > 5 && payload[0] == tlsx.ContentTypeHandshake {
		cuts := layout.ResolveAll(p.TLSRec)
		if r := p.TLSRecRandom; r != nil {
			recEnd := min(5+(int(payload[3])<<8|int(payload[4])), len(payload))
			for o := 5 + blobs.RandInt(r.Min, r.Max); o < recEnd; o += blobs.RandInt(r.Min, r.Max) {
				cuts = append(cuts, o)
			}
		}
		data, mapOff = tlsx.FragmentRecord(payload, cuts)
	}

	var bounds []int
	for _, o := range layout.ResolveAll(p.Split) {
		bounds = append(bounds, mapOff(o))
	}
	if r := p.Chunk; r != nil {
		for o := blobs.RandInt(r.Min, r.Max); o < len(data); o += blobs.RandInt(r.Min, r.Max) {
			bounds = append(bounds, o)
		}
	}
	oobAt := -1
	if p.OOB != nil {
		if o, ok := layout.Resolve(p.OOB.At); ok && o > 0 && o < len(payload) {
			oobAt = mapOff(o)
			bounds = append(bounds, oobAt)
		}
	}
	sort.Ints(bounds)
	segs := make([]Segment, 0, len(bounds)+1)
	prev := 0
	for _, b := range append(bounds, len(data)) {
		if b <= prev || b > len(data) {
			continue
		}
		segs = append(segs, Segment{Start: prev, End: b, OOB: b == oobAt})
		prev = b
	}
	if p.Disorder && len(segs) > 1 {
		segs[0].LowTTL = true
	}
	return data, segs
}

// TCPSocket is what the sender needs from a TCP connection.
type TCPSocket interface {
	net.Conn
	SetNoDelay(bool) error
	SyscallConn() (syscall.RawConn, error)
}

// Conn applies a TCPPlan to the first matching Write.
type Conn struct {
	TCPSocket
	plan  *TCPPlan
	first atomic.Bool
	// OnApply is called once with the segments actually sent (for logs/tests).
	OnApply func(data []byte, segs []Segment)
}

// Wrap returns c with the plan applied to its first write. A nil or empty
// plan returns c unchanged.
func Wrap(c net.Conn, plan *TCPPlan) net.Conn {
	if plan.Empty() {
		return c
	}
	s, ok := c.(TCPSocket)
	if !ok {
		return c
	}
	return &Conn{TCPSocket: s, plan: plan}
}

func (c *Conn) Write(b []byte) (int, error) {
	if !c.first.CompareAndSwap(false, true) || !c.plan.Matches(b) {
		return c.TCPSocket.Write(b)
	}
	data, segs := c.plan.Prepare(b)
	if c.OnApply != nil {
		c.OnApply(data, segs)
	}
	if err := SendSegments(c.TCPSocket, c.plan, data, segs); err != nil {
		return 0, err
	}
	return len(b), nil
}

// SendSegments writes data cut into segs on s.
func SendSegments(s TCPSocket, p *TCPPlan, data []byte, segs []Segment) error {
	if len(segs) <= 1 && !p.NeedsOOB() {
		_, err := s.Write(data)
		return err
	}
	if err := s.SetNoDelay(true); err != nil {
		return err
	}
	delay := DurRange{Min: time.Millisecond, Max: time.Millisecond}
	if p.Delay != nil {
		delay = *p.Delay
	}
	ttl := p.DisorderTTL
	if ttl == 0 {
		ttl = 1
	}
	for i, sg := range segs {
		chunk := data[sg.Start:sg.End]
		var err error
		switch {
		case sg.OOB:
			err = writeOOB(s, chunk, p.OOB.Byte)
		case sg.LowTTL:
			err = writeWithTTL(s, chunk, ttl)
		default:
			_, err = s.Write(chunk)
		}
		if err != nil {
			return err
		}
		if i < len(segs)-1 {
			if d := delay.pick(); d > 0 {
				time.Sleep(d)
			}
		}
	}
	return nil
}

func isV6(c net.Conn) bool {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP.To4() == nil
	}
	return false
}

func writeWithTTL(s TCPSocket, b []byte, ttl int) error {
	raw, err := s.SyscallConn()
	if err != nil {
		return err
	}
	v6 := isV6(s)
	var old int
	var oerr error
	if err := raw.Control(func(fd uintptr) {
		if old, oerr = getTTL(fd, v6); oerr == nil {
			oerr = setTTL(fd, v6, ttl)
		}
	}); err != nil {
		return err
	}
	if oerr != nil {
		return fmt.Errorf("set ttl: %w", oerr)
	}
	_, werr := s.Write(b)
	var rerr error
	_ = raw.Control(func(fd uintptr) { rerr = setTTL(fd, v6, old) })
	if werr != nil {
		return werr
	}
	if rerr != nil {
		return fmt.Errorf("restore ttl: %w", rerr)
	}
	return nil
}

func writeOOB(s TCPSocket, b []byte, oob byte) error {
	raw, err := s.SyscallConn()
	if err != nil {
		return err
	}
	buf := make([]byte, len(b)+1)
	copy(buf, b)
	buf[len(b)] = oob
	var serr error
	if err := raw.Write(func(fd uintptr) bool {
		var done bool
		done, serr = sendOOB(fd, buf)
		return done
	}); err != nil {
		return err
	}
	return serr
}
