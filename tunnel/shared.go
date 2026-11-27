// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunnel

import (
	"os"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

// SharedDevice lets successive tunnels (failover between strategies or
// transports) use one long-lived device — the OS TUN fd or a netstack —
// without closing it. Exactly one goroutine reads the real device; the
// current Handle receives the packets. Closing a Handle never closes the
// real device; Close on the SharedDevice does.
type SharedDevice struct {
	dev  tun.Device
	pkts chan []byte
	pool sync.Pool
	cur  atomic.Pointer[Handle]
	done chan struct{}
	once sync.Once
	err  atomic.Value
}

// NewShared starts reading dev.
func NewShared(dev tun.Device) *SharedDevice {
	s := &SharedDevice{dev: dev, pkts: make(chan []byte, 512), done: make(chan struct{})}
	s.pool.New = func() any { b := make([]byte, 65535); return &b }
	go s.pump()
	return s
}

func (s *SharedDevice) pump() {
	batch := s.dev.BatchSize()
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, bufOffset+65535)
	}
	sizes := make([]int, batch)
	for {
		n, err := s.dev.Read(bufs, sizes, bufOffset)
		if err != nil {
			s.err.Store(err)
			s.Close()
			return
		}
		if s.cur.Load() == nil {
			continue // no tunnel attached (switching): drop
		}
		for i := 0; i < n; i++ {
			bp := s.pool.Get().(*[]byte)
			p := append((*bp)[:0], bufs[i][bufOffset:bufOffset+sizes[i]]...)
			select {
			case s.pkts <- p:
			default:
				s.pool.Put(bp) // queue full: drop
			}
		}
	}
}

// Handle returns a new view and detaches the previous one.
func (s *SharedDevice) Handle() *Handle {
	h := &Handle{s: s, done: make(chan struct{}), events: make(chan tun.Event, 1)}
	h.events <- tun.EventUp
	if old := s.cur.Swap(h); old != nil {
		old.Close()
	}
	return h
}

// Close closes the real device.
func (s *SharedDevice) Close() error {
	var err error
	s.once.Do(func() {
		close(s.done)
		if h := s.cur.Swap(nil); h != nil {
			h.Close()
		}
		err = s.dev.Close()
	})
	return err
}

// Done is closed when the real device is closed or failed.
func (s *SharedDevice) Done() <-chan struct{} { return s.done }

// Handle is a tun.Device view of a SharedDevice.
type Handle struct {
	s      *SharedDevice
	done   chan struct{}
	events chan tun.Event
	once   sync.Once
}

func (h *Handle) File() *os.File { return nil }

func (h *Handle) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var p []byte
	select {
	case p = <-h.s.pkts:
	case <-h.done:
		return 0, os.ErrClosed
	case <-h.s.done:
		return 0, os.ErrClosed
	}
	n := 0
	for {
		sizes[n] = copy(bufs[n][offset:], p)
		b := p[:cap(p)]
		h.s.pool.Put(&b)
		n++
		if n == len(bufs) {
			return n, nil
		}
		select {
		case p = <-h.s.pkts:
		default:
			return n, nil
		}
	}
}

func (h *Handle) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-h.done:
		return 0, os.ErrClosed
	default:
	}
	return h.s.dev.Write(bufs, offset)
}

func (h *Handle) MTU() (int, error)        { return h.s.dev.MTU() }
func (h *Handle) Name() (string, error)    { return h.s.dev.Name() }
func (h *Handle) Events() <-chan tun.Event { return h.events }
func (h *Handle) BatchSize() int           { return 16 }

// Close detaches the handle; the real device stays open.
func (h *Handle) Close() error {
	h.once.Do(func() {
		close(h.done)
		h.s.cur.CompareAndSwap(h, nil)
		close(h.events)
	})
	return nil
}
