// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package desync

import (
	"context"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/rahyab/rahyab-core/blobs"
)

// UDPFake sends Repeats copies of a decoy payload before the first real
// datagram of a flow, from the very same socket (same 5-tuple), so a
// stateful DPI classifies the flow by the decoy (e.g. a QUIC Initial with a
// white-listed SNI) or gives up. With TTL set, the decoys expire after a few
// hops: they reach the DPI but not the server.
type UDPFake struct {
	Blob    string        `json:"blob"`
	Repeats int           `json:"repeats"`
	TTL     int           `json:"ttl,omitempty"`
	Gap     time.Duration `json:"gap,omitempty"`

	once sync.Once
	src  blobs.Source
	err  error
}

func (f *UDPFake) source() (blobs.Source, error) {
	f.once.Do(func() { f.src, f.err = blobs.Parse(f.Blob) })
	return f.src, f.err
}

const maxUDPDelayBudget = 2 * time.Second

// UDPPlan is the list of decoys sent before a UDP handshake (QUIC Initial or
// WireGuard handshake initiation).
type UDPPlan struct {
	Fakes []*UDPFake `json:"fakes,omitempty"`
	// Settle is a pause between the last decoy and the real packet.
	Settle time.Duration `json:"settle,omitempty"`
}

// Empty reports whether the plan sends nothing.
func (p *UDPPlan) Empty() bool { return p == nil || len(p.Fakes) == 0 }

// NeedsTTL reports whether any decoy needs a custom TTL.
func (p *UDPPlan) NeedsTTL() bool {
	if p == nil {
		return false
	}
	for _, f := range p.Fakes {
		if f.TTL > 0 {
			return true
		}
	}
	return false
}

// Validate resolves all blobs.
func (p *UDPPlan) Validate() error {
	if p == nil {
		return nil
	}
	if p.Settle < 0 || p.Settle > maxUDPDelayBudget {
		return fmt.Errorf("udp settle must be between 0 and %s", maxUDPDelayBudget)
	}
	delayBudget := p.Settle
	for _, f := range p.Fakes {
		if f == nil {
			return fmt.Errorf("udp plan contains a nil fake")
		}
		if f.Repeats <= 0 || f.Repeats > 100 {
			return fmt.Errorf("fake %s: repeats must be 1..100", f.Blob)
		}
		if f.TTL < 0 || f.TTL > 255 {
			return fmt.Errorf("fake %s: bad ttl", f.Blob)
		}
		if f.Gap < 0 || f.Gap > maxUDPDelayBudget {
			return fmt.Errorf("fake %s: gap must be between 0 and %s", f.Blob, maxUDPDelayBudget)
		}
		gaps := f.Repeats - 1
		if gaps > 0 && f.Gap > (maxUDPDelayBudget-delayBudget)/time.Duration(gaps) {
			return fmt.Errorf("udp plan delays exceed %s", maxUDPDelayBudget)
		}
		delayBudget += time.Duration(gaps) * f.Gap
		if _, err := f.source(); err != nil {
			return err
		}
	}
	return nil
}

// UDPStats reports what a plan sent.
type UDPStats struct {
	Packets int
	Bytes   int
}

// Sender abstracts the socket the decoys leave from.
type Sender struct {
	Send func(b []byte) error
	// SetTTL changes the TTL and returns a function restoring it. May be nil
	// when the transport cannot change the TTL (decoys with TTL are skipped).
	SetTTL func(ttl int) (restore func(), err error)
}

// Run sends all decoys. Delays are bounded by Validate so a malformed or
// user-supplied profile cannot stall a handshake indefinitely.
func (p *UDPPlan) Run(s Sender) (UDPStats, error) {
	return p.RunContext(context.Background(), s)
}

// RunContext sends all decoys and stops promptly when ctx is cancelled.
func waitContext(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (p *UDPPlan) RunContext(ctx context.Context, s Sender) (UDPStats, error) {
	var st UDPStats
	if err := ctx.Err(); err != nil {
		return st, err
	}
	if err := p.Validate(); err != nil {
		return st, err
	}
	if p.Empty() {
		return st, nil
	}
	for _, f := range p.Fakes {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		src, err := f.source()
		if err != nil {
			return st, err
		}
		restore := func() {}
		if f.TTL > 0 {
			if s.SetTTL == nil {
				return st, fmt.Errorf("fake %s: transport cannot set TTL", f.Blob)
			}
			if restore, err = s.SetTTL(f.TTL); err != nil {
				return st, fmt.Errorf("fake %s: set ttl: %w", f.Blob, err)
			}
		}
		for i := 0; i < f.Repeats; i++ {
			b := src.Next()
			if len(b) == 0 {
				continue
			}
			if err := s.Send(b); err != nil {
				restore()
				return st, err
			}
			st.Packets++
			st.Bytes += len(b)
			if f.Gap > 0 && i < f.Repeats-1 {
				if err := waitContext(ctx, f.Gap); err != nil {
					restore()
					return st, err
				}
			}
		}
		restore()
	}
	if err := waitContext(ctx, p.Settle); err != nil {
		return st, err
	}
	return st, nil
}

// UDPConnSender builds a Sender for an unconnected UDP socket and target.
func UDPConnSender(c *net.UDPConn, dst *net.UDPAddr) Sender {
	return Sender{
		Send: func(b []byte) error {
			_, err := c.WriteToUDP(b, dst)
			return err
		},
		SetTTL: func(ttl int) (func(), error) { return SetConnTTL(c, dst.IP.To4() == nil, ttl) },
	}
}

// SetConnTTL changes the TTL / hop limit of a socket and returns a restore func.
func SetConnTTL(c interface {
	SyscallConn() (syscall.RawConn, error)
}, v6 bool, ttl int) (func(), error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var old int
	var oerr error
	if err := raw.Control(func(fd uintptr) {
		if old, oerr = getTTL(fd, v6); oerr == nil {
			oerr = setTTL(fd, v6, ttl)
		}
	}); err != nil {
		return nil, err
	}
	if oerr != nil {
		return nil, oerr
	}
	return func() { _ = raw.Control(func(fd uintptr) { _ = setTTL(fd, v6, old) }) }, nil
}
