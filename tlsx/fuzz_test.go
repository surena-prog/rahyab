// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tlsx

import (
	"bytes"
	"testing"
)

func FuzzParseClientHello(f *testing.F) {
	f.Add(WrapRecord(BuildClientHello(HelloOptions{SNI: "consumer-masque.cloudflareclient.com", ALPN: []string{"h2"}, SessionID: true})))
	f.Add(WrapRecord(BuildClientHello(HelloOptions{SNI: "a.b", QUIC: true, PadTo: 600})))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		ch, err := ParseClientHello(b)
		if err == nil && ch.Host != "" {
			if ch.HostOff < 0 || ch.HostEnd > len(b) || ch.HostOff > ch.HostEnd {
				t.Fatalf("host offsets %d..%d out of %d", ch.HostOff, ch.HostEnd, len(b))
			}
			if string(b[ch.HostOff:ch.HostEnd]) != ch.Host {
				t.Fatalf("host %q at offsets is %q", ch.Host, b[ch.HostOff:ch.HostEnd])
			}
		}
		ms, err := ParseMarkers("method,host,endhost,sld,endsld,midsld,sniext+1,extlen,-1,host+999,1")
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range LayoutOf(b).ResolveAll(ms) {
			if o <= 0 || o >= len(b) {
				t.Fatalf("offset %d out of (0,%d)", o, len(b))
			}
		}
	})
}

// FragmentRecord must preserve the handshake bytes exactly and keep the
// offset map monotonic.
func FuzzFragmentRecord(f *testing.F) {
	f.Add(WrapRecord(BuildClientHello(HelloOptions{SNI: "example.com", SessionID: true})), 10, 50, 200)
	f.Fuzz(func(t *testing.T, rec []byte, c1, c2, c3 int) {
		out, mapOff := FragmentRecord(rec, []int{c1, c2, c3})
		if bytes.Equal(out, rec) {
			return
		}
		// Reassemble the fragments of the (possibly truncated) record; bytes
		// after it must be untouched.
		end := min(5+(int(rec[3])<<8|int(rec[4])), len(rec))
		var body []byte
		rest := out
		for len(body) < end-5 {
			if len(rest) < 5 || !bytes.Equal(rest[:3], rec[:3]) {
				t.Fatalf("bad fragment header")
			}
			n := int(rest[3])<<8 | int(rest[4])
			if n == 0 || 5+n > len(rest) {
				t.Fatalf("bad fragment length %d", n)
			}
			body = append(body, rest[5:5+n]...)
			rest = rest[5+n:]
		}
		if !bytes.Equal(body, rec[5:end]) || !bytes.Equal(rest, rec[end:]) {
			t.Fatalf("payload changed")
		}
		prev := -1
		for o := 0; o <= len(rec); o++ {
			m := mapOff(o)
			if m < prev || m > len(out) {
				t.Fatalf("map(%d)=%d after %d (len %d)", o, m, prev, len(out))
			}
			prev = m
		}
	})
}

func FuzzParseMarkers(f *testing.F) {
	f.Add("1,midsld,sniext+1,endhost-2")
	f.Fuzz(func(t *testing.T, s string) {
		ms, err := ParseMarkers(s)
		if err != nil {
			return
		}
		again, err := ParseMarkers(FormatMarkers(ms))
		if err != nil || FormatMarkers(again) != FormatMarkers(ms) {
			t.Fatalf("round trip %q -> %q: %v", s, FormatMarkers(ms), err)
		}
	})
}
