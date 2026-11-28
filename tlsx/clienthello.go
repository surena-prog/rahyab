// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package tlsx parses and builds TLS ClientHello messages and resolves
// zapret2-style position markers (host, midsld, sniext+1, -10, ...).
//
// The parser accepts both a TLS record (0x16 0x03 0x0X ...) as written on a
// TCP socket and a bare handshake message (0x01 ...) as carried in QUIC
// CRYPTO frames. All offsets are relative to the start of the given buffer.
package tlsx

import (
	"encoding/binary"
	"errors"
)

const (
	recordHeaderLen    = 5
	handshakeHeaderLen = 4

	ContentTypeHandshake   = 0x16
	HandshakeClientHello   = 0x01
	ExtServerName          = 0x0000
	ExtALPN                = 0x0010
	ExtPadding             = 0x0015
	ExtQUICTransportParams = 0x0039
)

var ErrNotClientHello = errors.New("tlsx: not a TLS ClientHello")

// ClientHello holds the offsets of the interesting fields of a ClientHello.
// Offsets are -1 when a field is absent.
type ClientHello struct {
	Record       bool // buffer starts with a TLS record header
	RecordVer    [2]byte
	HandshakeOff int // offset of the handshake header (0 or 5)
	SessionIDOff int // offset of the session id bytes (after its length byte)
	SessionIDLen int
	ExtLenOff    int // offset of the 2-byte extensions length field ("extlen")
	ExtStart     int // first extension
	ExtEnd       int // end of extensions (clamped to the buffer)
	SNIExtOff    int // start of the server_name extension data ("sniext")
	HostOff      int // first byte of the host name ("host")
	HostEnd      int // byte after the host name ("endhost")
	Host         string
	ALPN         []string
	Truncated    bool // the message is longer than the buffer (multi-segment)
}

// IsClientHello is a cheap check used on the first write of a connection.
func IsClientHello(b []byte) bool {
	if len(b) >= 6 && b[0] == ContentTypeHandshake && b[1] == 0x03 && b[5] == HandshakeClientHello {
		return true
	}
	return len(b) >= 4 && b[0] == HandshakeClientHello && b[1] == 0
}

// ParseClientHello extracts offsets from a (possibly truncated) ClientHello.
func ParseClientHello(b []byte) (*ClientHello, error) {
	ch := &ClientHello{SNIExtOff: -1, HostOff: -1, HostEnd: -1, ExtLenOff: -1, SessionIDOff: -1}
	p := 0
	switch {
	case len(b) >= 6 && b[0] == ContentTypeHandshake && b[1] == 0x03:
		ch.Record = true
		ch.RecordVer = [2]byte{b[1], b[2]}
		p = recordHeaderLen
	case len(b) >= 4 && b[0] == HandshakeClientHello:
	default:
		return nil, ErrNotClientHello
	}
	if len(b) < p+handshakeHeaderLen || b[p] != HandshakeClientHello {
		return nil, ErrNotClientHello
	}
	ch.HandshakeOff = p
	hsLen := int(b[p+1])<<16 | int(b[p+2])<<8 | int(b[p+3])
	if p+handshakeHeaderLen+hsLen > len(b) {
		ch.Truncated = true
	}
	p += handshakeHeaderLen
	r := reader{b: b, p: p}
	if !r.skip(2 + 32) { // legacy_version + random
		return nil, ErrNotClientHello
	}
	sidLen, ok := r.u8()
	if !ok || sidLen > 32 {
		return nil, ErrNotClientHello
	}
	ch.SessionIDOff, ch.SessionIDLen = r.p, sidLen
	if !r.skip(sidLen) || !r.skipVec16() || !r.skipVec8() { // session id, ciphers, compression
		return nil, ErrNotClientHello
	}
	ch.ExtLenOff = r.p
	extLen, ok := r.u16()
	if !ok {
		return ch, nil // no extensions (or truncated before them)
	}
	ch.ExtStart = r.p
	ch.ExtEnd = min(r.p+extLen, len(b))
	for r.p+4 <= ch.ExtEnd {
		typ, _ := r.u16()
		size, _ := r.u16()
		body := r.p
		if body+size > ch.ExtEnd {
			ch.Truncated = true
			size = ch.ExtEnd - body
		}
		switch typ {
		case ExtServerName:
			ch.SNIExtOff = body
			parseSNI(ch, b[:body+size], body)
		case ExtALPN:
			ch.ALPN = parseALPN(b[body : body+size])
		}
		r.p = body + size
	}
	return ch, nil
}

func parseSNI(ch *ClientHello, b []byte, body int) {
	// server_name_list length (2), name_type (1), host_name length (2), host_name
	if body+5 > len(b) || b[body+2] != 0 {
		return
	}
	n := int(binary.BigEndian.Uint16(b[body+3:]))
	start := body + 5
	end := start + n
	if n == 0 || end > len(b) {
		return
	}
	ch.HostOff, ch.HostEnd, ch.Host = start, end, string(b[start:end])
}

func parseALPN(b []byte) []string {
	if len(b) < 2 {
		return nil
	}
	var out []string
	p := 2
	for p < len(b) {
		n := int(b[p])
		p++
		if p+n > len(b) {
			break
		}
		out = append(out, string(b[p:p+n]))
		p += n
	}
	return out
}

type reader struct {
	b []byte
	p int
}

func (r *reader) skip(n int) bool {
	if r.p+n > len(r.b) {
		return false
	}
	r.p += n
	return true
}

func (r *reader) u8() (int, bool) {
	if r.p+1 > len(r.b) {
		return 0, false
	}
	v := int(r.b[r.p])
	r.p++
	return v, true
}

func (r *reader) u16() (int, bool) {
	if r.p+2 > len(r.b) {
		return 0, false
	}
	v := int(binary.BigEndian.Uint16(r.b[r.p:]))
	r.p += 2
	return v, true
}

func (r *reader) skipVec8() bool {
	n, ok := r.u8()
	return ok && r.skip(n)
}

func (r *reader) skipVec16() bool {
	n, ok := r.u16()
	return ok && r.skip(n)
}
