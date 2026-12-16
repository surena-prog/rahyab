// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/netx"
)

// NoiseBind is a wireguard-go conn.Bind that
//   - creates its sockets through netx.Dialer (VpnService.protect on Android),
//   - sends decoy datagrams from the same socket right before every handshake
//     initiation (AmneziaWG-style "junk" packets, QUIC/DNS/STUN look-alikes),
//   - writes the WARP "reserved" bytes (client id) into outgoing messages and
//     clears them on incoming ones.
type NoiseBind struct {
	Dialer   *netx.Dialer
	Decoys   *desync.UDPPlan
	Reserved [3]byte
	OnDecoys func(desync.UDPStats)
	// Port is the preferred local port when wireguard-go asks for any
	// (a source port a probe found to reach a working edge server).
	Port uint16

	mu    sync.Mutex
	conn4 *net.UDPConn
	conn6 *net.UDPConn
}

type bindEndpoint struct{ dst netip.AddrPort }

func (e *bindEndpoint) ClearSrc()           {}
func (e *bindEndpoint) SrcToString() string { return "" }
func (e *bindEndpoint) DstToString() string { return e.dst.String() }
func (e *bindEndpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}
func (e *bindEndpoint) DstIP() netip.Addr { return e.dst.Addr() }
func (e *bindEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

var _ conn.Bind = (*NoiseBind)(nil)

func (b *NoiseBind) listen(network string, port uint16) (*net.UDPConn, error) {
	lc := &net.ListenConfig{Control: b.Dialer.Control}
	addr := "0.0.0.0"
	if network == "udp6" {
		addr = "::"
	}
	pc, err := lc.ListenPacket(context.Background(), network, net.JoinHostPort(addr, strconv.Itoa(int(port))))
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// Open implements conn.Bind.
func (b *NoiseBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn4 != nil || b.conn6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	var fns []conn.ReceiveFunc
	var c4 *net.UDPConn
	var err error
	if port == 0 && b.Port != 0 {
		c4, err = b.listen("udp4", b.Port)
	}
	if c4 == nil {
		c4, err = b.listen("udp4", port)
	}
	if err == nil {
		b.conn4 = c4
		port = uint16(c4.LocalAddr().(*net.UDPAddr).Port)
		fns = append(fns, b.receiver(c4))
	}
	if c6, err6 := b.listen("udp6", port); err6 == nil {
		b.conn6 = c6
		fns = append(fns, b.receiver(c6))
	}
	if len(fns) == 0 {
		return nil, 0, err
	}
	return fns, port, nil
}

func (b *NoiseBind) receiver(c *net.UDPConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		p := packets[0][:n]
		if n >= 4 && p[0] >= 1 && p[0] <= 4 {
			p[1], p[2], p[3] = 0, 0, 0
		}
		sizes[0] = n
		eps[0] = &bindEndpoint{dst: netip.AddrPortFrom(from.Addr().Unmap(), from.Port())}
		return 1, nil
	}
}

// Close implements conn.Bind.
func (b *NoiseBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var errs []error
	if b.conn4 != nil {
		errs = append(errs, b.conn4.Close())
		b.conn4 = nil
	}
	if b.conn6 != nil {
		errs = append(errs, b.conn6.Close())
		b.conn6 = nil
	}
	return errors.Join(errs...)
}

// SetMark implements conn.Bind (unused: sockets are protected instead).
func (b *NoiseBind) SetMark(uint32) error { return nil }

// BatchSize implements conn.Bind.
func (b *NoiseBind) BatchSize() int { return 1 }

// ParseEndpoint implements conn.Bind.
func (b *NoiseBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &bindEndpoint{dst: ap}, nil
}

// Send implements conn.Bind.
func (b *NoiseBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*bindEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	c := b.conn4
	if e.dst.Addr().Is6() && !e.dst.Addr().Is4In6() {
		c = b.conn6
	}
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	dst := net.UDPAddrFromAddrPort(e.dst)
	for _, p := range bufs {
		if len(p) >= 4 && p[0] >= 1 && p[0] <= 4 {
			if p[0] == 1 && len(p) == 148 && !b.Decoys.Empty() {
				st, err := b.Decoys.Run(desync.UDPConnSender(c, dst))
				if err != nil {
					return err
				}
				if b.OnDecoys != nil {
					b.OnDecoys(st)
				}
			}
			p[1], p[2], p[3] = b.Reserved[0], b.Reserved[1], b.Reserved[2]
		}
		if _, err := c.WriteToUDP(p, dst); err != nil {
			return err
		}
	}
	return nil
}
