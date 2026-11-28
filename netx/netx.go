// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package netx creates the outbound sockets of the core.
//
// On Android every socket that must bypass the VPN has to be passed to
// VpnService.protect(fd); on iOS/macOS NetworkExtension the provider's own
// sockets bypass the tunnel automatically; on desktop a socket may be bound
// to a physical interface. All of this is hidden behind Dialer.
package netx

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"time"
)

// Protector excludes a socket from the VPN (Android VpnService.protect).
type Protector interface {
	Protect(fd int) bool
}

// ProtectFunc adapts a function to Protector.
type ProtectFunc func(fd int) bool

func (f ProtectFunc) Protect(fd int) bool { return f(fd) }

// Dialer creates protected TCP connections and UDP sockets.
type Dialer struct {
	Protector Protector     // optional
	Interface string        // optional: bind to this interface (Linux/Android: SO_BINDTODEVICE needs root)
	Timeout   time.Duration // TCP connect timeout, default 10s
}

var ErrProtect = errors.New("netx: VpnService.protect failed")

// Control is a net.Dialer / net.ListenConfig control function.
func (d *Dialer) Control(network, address string, c syscall.RawConn) error {
	if d == nil {
		return nil
	}
	var cerr error
	err := c.Control(func(fd uintptr) {
		if d.Protector != nil && !d.Protector.Protect(int(fd)) {
			cerr = ErrProtect
			return
		}
		if d.Interface != "" {
			cerr = bindToDevice(fd, network, d.Interface)
		}
	})
	if err != nil {
		return err
	}
	return cerr
}

func (d *Dialer) timeout() time.Duration {
	if d == nil || d.Timeout == 0 {
		return 10 * time.Second
	}
	return d.Timeout
}

// DialTCP connects to addr ("ip:port").
func (d *Dialer) DialTCP(ctx context.Context, addr string) (*net.TCPConn, error) {
	nd := &net.Dialer{Timeout: d.timeout(), Control: d.Control}
	c, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

// ListenUDP opens an unconnected UDP socket of the family of remote.
func (d *Dialer) ListenUDP(ctx context.Context, remote net.IP) (*net.UDPConn, error) {
	return d.ListenUDPPort(ctx, remote, 0)
}

// ListenUDPPort is ListenUDP on a given local port (0 = any).
func (d *Dialer) ListenUDPPort(ctx context.Context, remote net.IP, port uint16) (*net.UDPConn, error) {
	network, laddr := "udp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(int(port)))
	if remote.To4() == nil {
		network, laddr = "udp6", net.JoinHostPort("::", strconv.Itoa(int(port)))
	}
	lc := &net.ListenConfig{Control: d.Control}
	pc, err := lc.ListenPacket(ctx, network, laddr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// Resolver returns a resolver whose sockets are protected too.
func (d *Dialer) Resolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			nd := &net.Dialer{Timeout: 5 * time.Second, Control: d.Control}
			return nd.DialContext(ctx, network, address)
		},
	}
}

// DialContext dials any network ("tcp", "udp", ...) outside the VPN; host
// names are resolved with the protected resolver.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	nd := &net.Dialer{Timeout: d.timeout(), Control: d.Control, Resolver: d.Resolver()}
	return nd.DialContext(ctx, network, address)
}
