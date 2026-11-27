// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tlsx

import (
	"crypto/rand"
	"encoding/binary"
)

// HelloOptions configures a synthetic ClientHello used as a fake / decoy
// payload. It looks like a modern browser hello but is never meant to
// complete a handshake (the key share is random bytes).
type HelloOptions struct {
	SNI       string
	ALPN      []string
	QUIC      bool // TLS 1.3 only + quic_transport_parameters (for QUIC Initial fakes)
	PadTo     int  // pad the handshake message to at least this many bytes
	SessionID bool // add a 32 byte legacy session id (typical for TLS over TCP)
}

// BuildClientHello returns a handshake message (starting with 0x01).
func BuildClientHello(o HelloOptions) []byte {
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
	body = append(body, randBytes(32)...)
	if o.SessionID && !o.QUIC {
		body = append(body, 32)
		body = append(body, randBytes(32)...)
	} else {
		body = append(body, 0)
	}
	ciphers := []uint16{0x1301, 0x1302, 0x1303}
	if !o.QUIC {
		ciphers = append(ciphers, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035)
	}
	body = appendU16(body, uint16(2*len(ciphers)))
	for _, c := range ciphers {
		body = appendU16(body, c)
	}
	body = append(body, 1, 0) // compression: null

	var ext []byte
	if o.SNI != "" {
		sni := []byte(o.SNI)
		e := appendU16(nil, uint16(len(sni)+3))
		e = append(e, 0)
		e = appendU16(e, uint16(len(sni)))
		e = append(e, sni...)
		ext = appendExt(ext, ExtServerName, e)
	}
	if !o.QUIC {
		ext = appendExt(ext, 0x0017, nil)                   // extended_master_secret
		ext = appendExt(ext, 0xff01, []byte{0})             // renegotiation_info
		ext = appendExt(ext, 0x000b, []byte{1, 0})          // ec_point_formats
		ext = appendExt(ext, 0x0023, nil)                   // session_ticket
		ext = appendExt(ext, 0x0005, []byte{1, 0, 0, 0, 0}) // status_request
	}
	ext = appendExt(ext, 0x000a, []byte{0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18}) // supported_groups
	if len(o.ALPN) > 0 {
		var list []byte
		for _, p := range o.ALPN {
			list = append(list, byte(len(p)))
			list = append(list, p...)
		}
		ext = appendExt(ext, ExtALPN, append(appendU16(nil, uint16(len(list))), list...))
	}
	sig := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	sigb := appendU16(nil, uint16(2*len(sig)))
	for _, s := range sig {
		sigb = appendU16(sigb, s)
	}
	ext = appendExt(ext, 0x000d, sigb)
	ks := appendU16(nil, 36)
	ks = appendU16(ks, 0x001d)
	ks = appendU16(ks, 32)
	ks = append(ks, randBytes(32)...)
	ext = appendExt(ext, 0x0033, ks)           // key_share x25519
	ext = appendExt(ext, 0x002d, []byte{1, 1}) // psk_key_exchange_modes
	if o.QUIC {
		ext = appendExt(ext, 0x002b, []byte{2, 0x03, 0x04})
		ext = appendExt(ext, ExtQUICTransportParams, quicTransportParams())
	} else {
		ext = appendExt(ext, 0x002b, []byte{4, 0x03, 0x04, 0x03, 0x03})
	}

	msgLen := 4 + len(body) + 2 + len(ext)
	if o.PadTo > msgLen {
		pad := o.PadTo - msgLen - 4
		if pad < 0 {
			pad = 0
		}
		ext = appendExt(ext, ExtPadding, make([]byte, pad))
	}
	body = appendU16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := []byte{HandshakeClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(hs, body...)
}

// WrapRecord frames a handshake message into one TLS record.
func WrapRecord(hs []byte) []byte {
	rec := []byte{ContentTypeHandshake, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func quicTransportParams() []byte {
	var b []byte
	put := func(id uint64, val uint64) {
		v := appendVarint(nil, val)
		b = appendVarint(b, id)
		b = appendVarint(b, uint64(len(v)))
		b = append(b, v...)
	}
	put(0x01, 30000)   // max_idle_timeout
	put(0x03, 1472)    // max_udp_payload_size
	put(0x04, 1048576) // initial_max_data
	put(0x05, 524288)  // initial_max_stream_data_bidi_local
	put(0x06, 524288)  // initial_max_stream_data_bidi_remote
	put(0x07, 524288)  // initial_max_stream_data_uni
	put(0x08, 100)     // initial_max_streams_bidi
	put(0x09, 100)     // initial_max_streams_uni
	scid := randBytes(8)
	b = appendVarint(b, 0x0f) // initial_source_connection_id
	b = appendVarint(b, uint64(len(scid)))
	b = append(b, scid...)
	return b
}

func appendExt(b []byte, typ uint16, data []byte) []byte {
	b = appendU16(b, typ)
	b = appendU16(b, uint16(len(data)))
	return append(b, data...)
}

func appendU16(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }

// appendVarint encodes a QUIC variable-length integer (RFC 9000 §16).
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x80000000)
	default:
		return binary.BigEndian.AppendUint64(b, v|0xc000000000000000)
	}
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
