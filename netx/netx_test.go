// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package netx

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
)

func TestProtectorCalledForEverySocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := ln.Accept()
		if c != nil {
			c.Close()
		}
	}()
	var n atomic.Int32
	d := &Dialer{Protector: ProtectFunc(func(fd int) bool { n.Add(1); return fd > 0 })}
	c, err := d.DialTCP(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	u, err := d.ListenUDP(context.Background(), net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	u.Close()
	if n.Load() != 2 {
		t.Fatalf("protect called %d times", n.Load())
	}
	refuse := &Dialer{Protector: ProtectFunc(func(int) bool { return false })}
	if _, err := refuse.DialTCP(context.Background(), ln.Addr().String()); err == nil {
		t.Fatal("unprotected socket must not be used")
	}
}
