// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tlsx

import "sort"

// FragmentRecord splits one TLS record into several records at the given
// payload offsets (offsets are relative to the start of rec, i.e. they include
// the 5 byte record header, exactly like the markers resolved on rec).
//
// This is "TLS record fragmentation": the server reassembles the handshake
// from all records (RFC 8446 §5.1), while a DPI that only inspects the first
// record does not see the whole ClientHello / SNI.
//
// It returns the new buffer and a function that maps an offset of the
// original record to the equivalent offset in the new buffer, so TCP split
// markers can be applied after fragmentation.
func FragmentRecord(rec []byte, cuts []int) ([]byte, func(int) int) {
	ident := func(o int) int { return o }
	if len(rec) < recordHeaderLen+1 || rec[0] < 0x14 || rec[0] > 0x18 {
		return rec, ident
	}
	bodyLen := int(rec[3])<<8 | int(rec[4])
	end := recordHeaderLen + bodyLen
	if end > len(rec) {
		end = len(rec)
	}
	var valid []int
	for _, c := range cuts {
		if c > recordHeaderLen && c < end {
			valid = append(valid, c)
		}
	}
	sort.Ints(valid)
	valid = dedup(valid)
	if len(valid) == 0 {
		return rec, ident
	}
	out := make([]byte, 0, len(rec)+recordHeaderLen*len(valid))
	prev := recordHeaderLen
	for _, c := range append(valid, end) {
		frag := rec[prev:c]
		out = append(out, rec[0], rec[1], rec[2], byte(len(frag)>>8), byte(len(frag)))
		out = append(out, frag...)
		prev = c
	}
	out = append(out, rec[end:]...) // anything after the record stays as is
	mapper := func(o int) int {
		// every cut strictly before o inserted one extra header before o
		n := sort.SearchInts(valid, o) // number of cuts < o
		return o + recordHeaderLen*n
	}
	return out, mapper
}

func dedup(s []int) []int {
	if len(s) < 2 {
		return s
	}
	out := s[:1]
	for _, v := range s[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}
