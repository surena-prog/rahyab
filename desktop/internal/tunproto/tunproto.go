// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package tunproto is the wire protocol between the desktop app (unprivileged,
// runs the engine) and rahyab-tun (privileged, owns the TUN adapter).
//
// Windows: rahyab-tun.exe runs as SYSTEM and relays packets over a pipe (as
// described below). Linux: rahyab-tun runs as the user with only
// CAP_NET_ADMIN, exchanges the same Config/Reply lines over stdin/stdout and
// hands the TUN file descriptor itself to the app, so no packets are
// relayed.
//
// The app connects to the helper's named pipe and sends one JSON Config line;
// the helper answers with one JSON Reply line. After that both directions
// carry raw IP packets, each prefixed with its length as a big-endian uint16.
// The helper never parses anything but this config and packet lengths, which
// keeps the privileged part small.
package tunproto

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
)

// Config is sent by the app.
type Config struct {
	Addresses []string `json:"addresses"` // interface addresses with prefix, e.g. 172.16.0.2/32
	Routes    []string `json:"routes"`    // prefixes routed into the tunnel
	DNS       []string `json:"dns"`       // DNS servers set on the adapter
	MTU       int      `json:"mtu"`
}

// Reply is sent by the helper.
type Reply struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Name    string `json:"name,omitempty"`    // adapter name
	Version string `json:"version,omitempty"` // helper version
	// Warnings are non-fatal problems (e.g. DNS could not be set).
	Warnings []string `json:"warnings,omitempty"`
}

// MaxRoutes bounds the work an app can ask of the helper.
const MaxRoutes = 8192

// MaxPacket is the largest frame accepted in either direction.
const MaxPacket = 65535

var sidRe = regexp.MustCompile(`^S-1-5-21(-[0-9]{1,10}){3,4}$|^S-1-5-18$`)

// ValidSID reports whether s looks like a local/domain user SID (or SYSTEM).
func ValidSID(s string) bool { return sidRe.MatchString(s) }

// PipeName is the per-user pipe of the helper.
func PipeName(sid string) string { return `\\.\pipe\rahyab-tun-` + sid }

// TaskName is the per-user scheduled task that starts the helper.
func TaskName(sid string) string { return `\Rahyab\TUN-` + sid }

// Parsed is a validated Config.
type Parsed struct {
	Addresses []netip.Prefix
	Routes    []netip.Prefix
	DNS       []netip.Addr
	MTU       int
}

// Validate checks everything the helper will hand to Windows.
func (c Config) Validate() (Parsed, error) {
	var p Parsed
	if c.MTU == 0 {
		c.MTU = 1280
	}
	if c.MTU < 576 || c.MTU > 9000 {
		return p, fmt.Errorf("mtu %d out of range", c.MTU)
	}
	p.MTU = c.MTU
	if len(c.Addresses) == 0 || len(c.Addresses) > 8 {
		return p, errors.New("1-8 addresses required")
	}
	if len(c.Routes) == 0 || len(c.Routes) > MaxRoutes {
		return p, fmt.Errorf("1-%d routes required", MaxRoutes)
	}
	if len(c.DNS) > 8 {
		return p, errors.New("too many DNS servers")
	}
	for _, s := range c.Addresses {
		a, err := netip.ParsePrefix(s)
		if err != nil {
			return p, fmt.Errorf("address %q: %w", s, err)
		}
		p.Addresses = append(p.Addresses, a)
	}
	for _, s := range c.Routes {
		r, err := netip.ParsePrefix(s)
		if err != nil {
			return p, fmt.Errorf("route %q: %w", s, err)
		}
		p.Routes = append(p.Routes, r.Masked())
	}
	for _, s := range c.DNS {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, fmt.Errorf("dns %q: %w", s, err)
		}
		p.DNS = append(p.DNS, a)
	}
	return p, nil
}

// WriteJSONLine writes v as one JSON line.
func WriteJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// ReadJSONLine reads one JSON line (at most 1 MiB) into v.
func ReadJSONLine(r *bufio.Reader, v any) error {
	var line []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return err
		}
		line = append(line, chunk...)
		if len(line) > 1<<20 {
			return errors.New("control line too long")
		}
		if !isPrefix {
			break
		}
	}
	return json.Unmarshal(line, v)
}

// WriteFrame writes one length-prefixed packet.
func WriteFrame(w io.Writer, pkt []byte) error {
	if len(pkt) > MaxPacket {
		return errors.New("packet too large")
	}
	var h [2]byte
	binary.BigEndian.PutUint16(h[:], uint16(len(pkt)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	_, err := w.Write(pkt)
	return err
}

// ReadFrame reads one packet into buf and returns its length. A packet larger
// than buf is discarded (its length is still consumed) and 0 is returned.
func ReadFrame(r io.Reader, buf []byte) (int, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n > len(buf) {
		_, err := io.CopyN(io.Discard, r, int64(n))
		return 0, err
	}
	_, err := io.ReadFull(r, buf[:n])
	return n, err
}
