// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunnel

import (
	"encoding/binary"
	"testing"
)

func csum(b []byte, initial uint32) uint16 {
	s := initial
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func synV4(mss uint16) []byte {
	p := make([]byte, 20+28)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = 64, 6
	copy(p[12:16], []byte{172, 16, 0, 2})
	copy(p[16:20], []byte{1, 1, 1, 1})
	tcp := p[20:]
	binary.BigEndian.PutUint16(tcp[0:], 40000)
	binary.BigEndian.PutUint16(tcp[2:], 443)
	tcp[12] = 7 << 4 // 28 bytes
	tcp[13] = 0x02
	copy(tcp[20:], []byte{1, 1, 4, 2, 2, 4, byte(mss >> 8), byte(mss)}) // NOP NOP SACK-perm MSS
	fixV4(p)
	return p
}

func fixV4(p []byte) {
	tcp := p[20:]
	tcp[16], tcp[17] = 0, 0
	pseudo := uint32(binary.BigEndian.Uint16(p[12:])) + uint32(binary.BigEndian.Uint16(p[14:])) +
		uint32(binary.BigEndian.Uint16(p[16:])) + uint32(binary.BigEndian.Uint16(p[18:])) + 6 + uint32(len(tcp))
	binary.BigEndian.PutUint16(tcp[16:], csum(tcp, pseudo))
}

func TestClampMSS(t *testing.T) {
	p := synV4(1460)
	if !ClampMSS(p, 1160) {
		t.Fatal("not clamped")
	}
	if got := binary.BigEndian.Uint16(p[20+26:]); got != 1160 {
		t.Fatalf("mss %d", got)
	}
	want := binary.BigEndian.Uint16(p[36:38])
	fixV4(p)
	if binary.BigEndian.Uint16(p[36:38]) != want {
		t.Fatalf("incremental checksum %x, full %x", want, binary.BigEndian.Uint16(p[36:38]))
	}
	small := synV4(1000)
	if ClampMSS(small, 1160) {
		t.Fatal("smaller MSS must stay")
	}
	ack := synV4(1460)
	ack[20+13] = 0x10
	if ClampMSS(ack, 1160) {
		t.Fatal("non-SYN must stay")
	}
	if ClampMSS([]byte{0x45, 0, 0}, 1000) || ClampMSS(nil, 1) {
		t.Fatal("short packets")
	}
}
