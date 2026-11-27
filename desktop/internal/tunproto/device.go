// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunproto

import (
	"bufio"
	"errors"
	"net"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// Device is a tun.Device whose packets travel over the helper's pipe: the
// engine in the unprivileged app reads and writes it like a local TUN.
type Device struct {
	conn   net.Conn
	r      *bufio.Reader
	wmu    sync.Mutex
	w      *bufio.Writer
	mtu    int
	name   string
	events chan tun.Event
	once   sync.Once
}

// NewDevice wraps an established pipe (after the Config/Reply exchange; r
// must be the reader used for the reply so no buffered bytes are lost).
func NewDevice(conn net.Conn, r *bufio.Reader, mtu int, name string) *Device {
	d := &Device{
		conn:   conn,
		r:      r,
		w:      bufio.NewWriterSize(conn, 256<<10),
		mtu:    mtu,
		name:   name,
		events: make(chan tun.Event, 1),
	}
	d.events <- tun.EventUp
	return d
}

func (d *Device) File() *os.File { return nil }

func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := ReadFrame(d.r, bufs[0][offset:])
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue // oversized packet dropped
		}
		sizes[0] = n
		return 1, nil
	}
}

func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	for i, b := range bufs {
		if err := WriteFrame(d.w, b[offset:]); err != nil {
			return i, err
		}
	}
	if err := d.w.Flush(); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

func (d *Device) MTU() (int, error)        { return d.mtu, nil }
func (d *Device) Name() (string, error)    { return d.name, nil }
func (d *Device) Events() <-chan tun.Event { return d.events }
func (d *Device) BatchSize() int           { return 1 }

// Close closes the pipe; the helper then removes the adapter and its routes.
func (d *Device) Close() error {
	err := errors.New("already closed")
	d.once.Do(func() {
		err = d.conn.Close()
		close(d.events)
	})
	return err
}
