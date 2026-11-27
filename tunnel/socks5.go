// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Upstream opens connections through the tunnel (e.g. *netstack.Net).
type Upstream interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// SOCKS5 is a small SOCKS5 server (RFC 1928): CONNECT and UDP ASSOCIATE,
// optional username/password (RFC 1929). It listens on loopback by default.
type SOCKS5 struct {
	Up       Upstream
	Addr     string // default 127.0.0.1:0
	User     string
	Password string
	Logf     func(format string, args ...any)

	ln     net.Listener
	wg     sync.WaitGroup
	closed chan struct{}
}

// Start begins listening and returns the bound address.
func (s *SOCKS5) Start() (string, error) {
	if s.Addr == "" {
		s.Addr = "127.0.0.1:0"
	}
	if s.Logf == nil {
		s.Logf = func(string, ...any) {}
	}
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return "", err
	}
	s.ln = ln
	s.closed = make(chan struct{})
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				if err := s.handle(c); err != nil {
					s.Logf("socks5: %v", err)
				}
			}()
		}
	}()
	return ln.Addr().String(), nil
}

// Close stops the server.
func (s *SOCKS5) Close() error {
	if s.ln == nil {
		return nil
	}
	close(s.closed)
	err := s.ln.Close()
	return err
}

const (
	socksVer      = 5
	cmdConnect    = 1
	cmdUDPAssoc   = 3
	atypIPv4      = 1
	atypDomain    = 3
	atypIPv6      = 4
	repSucceeded  = 0
	repFailure    = 1
	repCmdUnsupp  = 7
	repHostUnreac = 4
)

func (s *SOCKS5) handle(c net.Conn) error {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != socksVer {
		return errors.New("bad greeting")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}
	want := byte(0x00)
	if s.User != "" {
		want = 0x02
	}
	ok := false
	for _, m := range methods {
		if m == want {
			ok = true
		}
	}
	if !ok {
		_, _ = c.Write([]byte{socksVer, 0xff})
		return errors.New("no acceptable auth method")
	}
	if _, err := c.Write([]byte{socksVer, want}); err != nil {
		return err
	}
	if want == 0x02 {
		if err := s.auth(c); err != nil {
			return err
		}
	}
	req := make([]byte, 3)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != socksVer {
		return errors.New("bad request")
	}
	dst, err := readAddr(c)
	if err != nil {
		return err
	}
	_ = c.SetDeadline(time.Time{})
	switch req[1] {
	case cmdConnect:
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		up, err := s.Up.DialContext(ctx, "tcp", dst)
		cancel()
		if err != nil {
			_ = reply(c, repHostUnreac, nil)
			return fmt.Errorf("connect %s: %w", dst, err)
		}
		defer up.Close()
		if err := reply(c, repSucceeded, up.LocalAddr()); err != nil {
			return err
		}
		relay(c, up)
		return nil
	case cmdUDPAssoc:
		return s.udpAssociate(c)
	default:
		_ = reply(c, repCmdUnsupp, nil)
		return fmt.Errorf("unsupported command %d", req[1])
	}
}

func (s *SOCKS5) auth(c net.Conn) error {
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil || h[0] != 1 {
		return errors.New("bad auth")
	}
	u := make([]byte, h[1])
	if _, err := io.ReadFull(c, u); err != nil {
		return err
	}
	pl := make([]byte, 1)
	if _, err := io.ReadFull(c, pl); err != nil {
		return err
	}
	p := make([]byte, pl[0])
	if _, err := io.ReadFull(c, p); err != nil {
		return err
	}
	if string(u) != s.User || string(p) != s.Password {
		_, _ = c.Write([]byte{1, 1})
		return errors.New("auth failed")
	}
	_, err := c.Write([]byte{1, 0})
	return err
}

func readAddr(r io.Reader) (string, error) {
	t := make([]byte, 1)
	if _, err := io.ReadFull(r, t); err != nil {
		return "", err
	}
	var host string
	switch t[0] {
	case atypIPv4, atypIPv6:
		n := 4
		if t[0] == atypIPv6 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		a, _ := netip.AddrFromSlice(b)
		host = a.String()
	case atypDomain:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", errors.New("bad address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb)))), nil
}

func appendAddr(b []byte, a net.Addr) []byte {
	var ap netip.AddrPort
	switch v := a.(type) {
	case *net.TCPAddr:
		ap = v.AddrPort()
	case *net.UDPAddr:
		ap = v.AddrPort()
	}
	ip := ap.Addr().Unmap()
	if !ip.IsValid() {
		ip = netip.IPv4Unspecified()
	}
	if ip.Is4() {
		b = append(b, atypIPv4)
	} else {
		b = append(b, atypIPv6)
	}
	b = append(b, ip.AsSlice()...)
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

func reply(c net.Conn, code byte, bound net.Addr) error {
	b := []byte{socksVer, code, 0}
	b = appendAddr(b, bound)
	_, err := c.Write(b)
	return err
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

// udpAssociate relays datagrams for the lifetime of the TCP control connection.
func (s *SOCKS5) udpAssociate(ctrl net.Conn) error {
	host, _, _ := net.SplitHostPort(ctrl.LocalAddr().String())
	pc, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		_ = reply(ctrl, repFailure, nil)
		return err
	}
	defer pc.Close()
	if err := reply(ctrl, repSucceeded, pc.LocalAddr()); err != nil {
		return err
	}
	var mu sync.Mutex
	flows := map[string]net.Conn{}
	defer func() {
		mu.Lock()
		for _, f := range flows {
			_ = f.Close()
		}
		mu.Unlock()
	}()
	go func() { // the association ends when the control connection closes
		_, _ = io.Copy(io.Discard, ctrl)
		_ = pc.Close()
	}()
	buf := make([]byte, 65535)
	for {
		n, client, err := pc.ReadFrom(buf)
		if err != nil {
			return nil
		}
		if n < 4 || buf[2] != 0 { // fragmentation is not supported
			continue
		}
		r := &sliceReader{b: buf[3:n]}
		dst, err := readAddr(r)
		if err != nil {
			continue
		}
		payload := r.b[r.p:]
		mu.Lock()
		up, ok := flows[dst]
		mu.Unlock()
		if !ok {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			up, err = s.Up.DialContext(ctx, "udp", dst)
			cancel()
			if err != nil {
				continue
			}
			mu.Lock()
			flows[dst] = up
			mu.Unlock()
			go func(up net.Conn, client net.Addr) {
				rb := make([]byte, 65535)
				for {
					_ = up.SetReadDeadline(time.Now().Add(2 * time.Minute))
					m, err := up.Read(rb)
					if err != nil {
						mu.Lock()
						delete(flows, dst)
						mu.Unlock()
						_ = up.Close()
						return
					}
					out := appendAddr([]byte{0, 0, 0}, up.RemoteAddr())
					out = append(out, rb[:m]...)
					_, _ = pc.WriteTo(out, client)
				}
			}(up, client)
		}
		_, _ = up.Write(payload)
	}
}

type sliceReader struct {
	b []byte
	p int
}

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.p >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.p:])
	r.p += n
	return n, nil
}
