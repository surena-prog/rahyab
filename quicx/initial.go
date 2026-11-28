// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package quicx builds and parses QUIC v1 Initial packets (RFC 9000/9001).
//
// It is used to generate decoy ("fake") Initial packets carrying a
// ClientHello with an arbitrary SNI, e.g. a domestic white-listed domain,
// which are sent from the same UDP socket right before the real QUIC
// handshake. Because the Initial keys are derived from the public
// Destination Connection ID, any DPI can decrypt them, and so can we
// (ParseInitial), which the tests use to verify the output.
package quicx

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Version1 is QUIC v1.
const Version1 uint32 = 0x00000001

// initialSaltV1 is from RFC 9001 §5.2.
var initialSaltV1 = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// MinInitialSize is the minimum UDP payload of a client Initial.
const MinInitialSize = 1200

type keys struct {
	aead cipher.AEAD
	iv   []byte
	hp   cipher.Block
}

func expandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0) // empty context
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		panic(err) // only on invalid length, which is constant here
	}
	return out
}

func clientInitialKeys(dcid []byte) (*keys, error) {
	initial, err := hkdf.Extract(sha256.New, dcid, initialSaltV1)
	if err != nil {
		return nil, err
	}
	secret := expandLabel(initial, "client in", 32)
	key := expandLabel(secret, "quic key", 16)
	iv := expandLabel(secret, "quic iv", 12)
	hpKey := expandLabel(secret, "quic hp", 16)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	return &keys{aead: aead, iv: iv, hp: hp}, nil
}

func (k *keys) nonce(pn uint64) []byte {
	n := make([]byte, len(k.iv))
	copy(n, k.iv)
	for i := 0; i < 8; i++ {
		n[len(n)-1-i] ^= byte(pn >> (8 * i))
	}
	return n
}

// InitialOptions configures BuildInitial.
type InitialOptions struct {
	DCID    []byte // nil = 8 random bytes
	SCID    []byte // nil = 8 random bytes
	Size    int    // target UDP payload size, >= 1200 (default 1200)
	PNumber uint32
}

// BuildInitial wraps a TLS handshake message (ClientHello, starting with
// 0x01) into a protected QUIC v1 client Initial packet.
func BuildInitial(clientHello []byte, o InitialOptions) ([]byte, error) {
	if o.DCID == nil {
		o.DCID = random(8)
	}
	if o.SCID == nil {
		o.SCID = random(8)
	}
	if len(o.DCID) > 20 || len(o.SCID) > 20 {
		return nil, errors.New("quicx: connection id longer than 20 bytes")
	}
	if o.Size < MinInitialSize {
		o.Size = MinInitialSize
	}
	k, err := clientInitialKeys(o.DCID)
	if err != nil {
		return nil, err
	}
	const pnLen = 4
	hdr := []byte{0xc0 | (pnLen - 1)} // long header, fixed bit, type Initial
	hdr = binary.BigEndian.AppendUint32(hdr, Version1)
	hdr = append(hdr, byte(len(o.DCID)))
	hdr = append(hdr, o.DCID...)
	hdr = append(hdr, byte(len(o.SCID)))
	hdr = append(hdr, o.SCID...)
	hdr = append(hdr, 0) // token length

	// CRYPTO frame
	var payload []byte
	payload = append(payload, 0x06)
	payload = appendVarint(payload, 0)
	payload = appendVarint(payload, uint64(len(clientHello)))
	payload = append(payload, clientHello...)

	// header so far + 2 byte length + pn + payload + tag
	fixed := len(hdr) + 2 + pnLen + aeadOverhead
	if pad := o.Size - fixed - len(payload); pad > 0 {
		payload = append(payload, make([]byte, pad)...) // PADDING frames
	}
	length := pnLen + len(payload) + aeadOverhead
	if length >= 1<<14 {
		return nil, fmt.Errorf("quicx: payload too large (%d)", length)
	}
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(length)|0x4000)
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, o.PNumber)

	pkt := k.aead.Seal(hdr, k.nonce(uint64(o.PNumber)), payload, hdr)

	// header protection
	sample := pkt[pnOff+4 : pnOff+4+16]
	mask := make([]byte, 16)
	k.hp.Encrypt(mask, sample)
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt, nil
}

const aeadOverhead = 16

// Initial is a decrypted client Initial packet.
type Initial struct {
	Version uint32
	DCID    []byte
	SCID    []byte
	Crypto  []byte // reassembled CRYPTO data starting at offset 0 (may be partial)
}

// IsInitial reports whether b looks like a QUIC long header Initial.
func IsInitial(b []byte) bool {
	return len(b) >= 7 && b[0]&0xc0 == 0xc0 && b[0]&0x30 == 0 &&
		binary.BigEndian.Uint32(b[1:5]) == Version1
}

// ParseInitial removes protection from a QUIC v1 client Initial and returns
// the CRYPTO data. Only frames at offset 0..n contiguous are collected.
func ParseInitial(b []byte) (*Initial, error) {
	if !IsInitial(b) {
		return nil, errors.New("quicx: not a QUIC v1 Initial")
	}
	p := 5
	dl := int(b[p])
	p++
	if p+dl+1 > len(b) {
		return nil, errors.New("quicx: short packet")
	}
	in := &Initial{Version: Version1, DCID: append([]byte(nil), b[p:p+dl]...)}
	p += dl
	sl := int(b[p])
	p++
	if p+sl > len(b) {
		return nil, errors.New("quicx: short packet")
	}
	in.SCID = append([]byte(nil), b[p:p+sl]...)
	p += sl
	tokLen, n := readVarint(b[p:])
	if n == 0 || tokLen > uint64(len(b)) {
		return nil, errors.New("quicx: bad token length")
	}
	p += n + int(tokLen)
	if p >= len(b) {
		return nil, errors.New("quicx: short packet")
	}
	length, n := readVarint(b[p:])
	if n == 0 || length > uint64(len(b)) {
		return nil, errors.New("quicx: bad length")
	}
	p += n
	pnOff := p
	if pnOff+4+16 > len(b) || pnOff+int(length) > len(b) || int(length) < 4+16 {
		return nil, errors.New("quicx: short packet")
	}
	k, err := clientInitialKeys(in.DCID)
	if err != nil {
		return nil, err
	}
	pkt := append([]byte(nil), b[:pnOff+int(length)]...)
	mask := make([]byte, 16)
	k.hp.Encrypt(mask, pkt[pnOff+4:pnOff+4+16])
	pkt[0] ^= mask[0] & 0x0f
	pnLen := int(pkt[0]&0x03) + 1
	var pn uint64
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(pkt[pnOff+i])
	}
	hdr := pkt[:pnOff+pnLen]
	plain, err := k.aead.Open(nil, k.nonce(pn), pkt[pnOff+pnLen:], hdr)
	if err != nil {
		return nil, fmt.Errorf("quicx: decrypt: %w", err)
	}
	in.Crypto = collectCrypto(plain)
	return in, nil
}

type cryptoChunk struct {
	off  uint64
	data []byte
}

func collectCrypto(plain []byte) []byte {
	var chunks []cryptoChunk
	p := 0
	for p < len(plain) {
		switch t := plain[p]; {
		case t == 0x00 || t == 0x01: // PADDING, PING
			p++
		case t == 0x06:
			p++
			off, n1 := readVarint(plain[p:])
			p += n1
			l, n2 := readVarint(plain[p:])
			p += n2
			if n1 == 0 || n2 == 0 || l > uint64(len(plain)-p) {
				return assemble(chunks)
			}
			chunks = append(chunks, cryptoChunk{off, plain[p : p+int(l)]})
			p += int(l)
		default:
			return assemble(chunks) // ACK etc. are not expected in a first Initial
		}
	}
	return assemble(chunks)
}

// assemble joins CRYPTO chunks into a contiguous stream starting at 0.
func assemble(chunks []cryptoChunk) []byte {
	var out []byte
	for progress := true; progress; {
		progress = false
		for _, c := range chunks {
			have := uint64(len(out))
			if c.off <= have && c.off+uint64(len(c.data)) > have {
				out = append(out, c.data[have-c.off:]...)
				progress = true
			}
		}
	}
	return out
}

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

func readVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	l := 1 << (b[0] >> 6)
	if len(b) < l {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < l; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, l
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
