// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package desync

import (
	"io"
	"net"
	"syscall"
	"time"
)

type rawConner interface {
	SyscallConn() (syscall.RawConn, error)
}

// ttlRoundTrip sets a distinctive TTL on a socket and reads it back.
func ttlRoundTrip(c rawConner) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	const probe = 42
	ok := false
	_ = raw.Control(func(fd uintptr) {
		old, err := getTTL(fd, false)
		if err != nil || setTTL(fd, false, probe) != nil {
			return
		}
		got, err := getTTL(fd, false)
		_ = setTTL(fd, false, old)
		ok = err == nil && got == probe
	})
	return ok
}

// CanSetUDPTTL reports whether this process may change the TTL of UDP sockets.
func CanSetUDPTTL() bool {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return false
	}
	defer c.Close()
	return ttlRoundTrip(c)
}

// CanSetTCPTTL reports whether this process may change the TTL of TCP sockets.
func CanSetTCPTTL() bool {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return false
	}
	defer l.Close()
	return ttlRoundTrip(l)
}

// CanSendOOB checks that urgent data can be sent and that a receiver without
// SO_OOBINLINE gets the normal stream without the urgent byte.
func CanSendOOB() bool {
	if !oobSupported {
		return false
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return false
	}
	defer l.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		b, _ := io.ReadAll(io.LimitReader(c, 3))
		got <- b
	}()
	c, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		return false
	}
	defer c.Close()
	if err := writeOOB(c, []byte("ab"), 'X'); err != nil {
		return false
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := c.Write([]byte("c")); err != nil {
		return false
	}
	select {
	case b := <-got:
		return string(b) == "abc"
	case <-time.After(3 * time.Second):
		return false
	}
}
