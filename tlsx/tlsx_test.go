// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tlsx

import (
	"bytes"
	"testing"
)

func sampleHello(t *testing.T, sni string) []byte {
	t.Helper()
	return WrapRecord(BuildClientHello(HelloOptions{SNI: sni, ALPN: []string{"h2"}, SessionID: true}))
}

func TestParseBuiltHello(t *testing.T) {
	rec := sampleHello(t, "www.example.com")
	ch, err := ParseClientHello(rec)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Host != "www.example.com" || string(rec[ch.HostOff:ch.HostEnd]) != "www.example.com" {
		t.Fatalf("host %q at %d..%d", ch.Host, ch.HostOff, ch.HostEnd)
	}
	if !ch.Record || ch.Truncated || ch.SessionIDLen != 32 {
		t.Fatalf("unexpected %+v", ch)
	}
	if len(ch.ALPN) != 1 || ch.ALPN[0] != "h2" {
		t.Fatalf("alpn %v", ch.ALPN)
	}
	// bare handshake (QUIC CRYPTO) form
	ch2, err := ParseClientHello(rec[5:])
	if err != nil || ch2.Host != "www.example.com" || ch2.HostOff != ch.HostOff-5 {
		t.Fatalf("bare: %v %+v", err, ch2)
	}
}

func TestTruncatedHelloStillFindsSNI(t *testing.T) {
	rec := sampleHello(t, "cloudflare.com")
	ch, err := ParseClientHello(rec)
	if err != nil {
		t.Fatal(err)
	}
	cut := rec[:ch.HostEnd+2]
	ch2, err := ParseClientHello(cut)
	if err != nil || ch2.Host != "cloudflare.com" || !ch2.Truncated {
		t.Fatalf("%v %+v", err, ch2)
	}
}

func TestMarkers(t *testing.T) {
	rec := sampleHello(t, "www.example.com")
	l := LayoutOf(rec)
	ms, err := ParseMarkers("1,host,midsld,endsld,sld,endhost-2,sniext+1,extlen,-10")
	if err != nil {
		t.Fatal(err)
	}
	host := l.Host
	want := map[string]int{
		"1":         1,
		"host":      host,
		"sld":       host + 4,
		"midsld":    host + 4 + 3, // "example" -> 7/2 = 3
		"endsld":    host + 11,
		"endhost-2": host + 15 - 2,
		"sniext+1":  l.SNIExt + 1,
		"extlen":    l.ExtLen,
		"-10":       len(rec) - 10,
	}
	for _, m := range ms {
		got, ok := l.Resolve(m)
		if !ok || got != want[m.String()] {
			t.Errorf("%s: got %d ok=%v want %d", m, got, ok, want[m.String()])
		}
	}
	if FormatMarkers(ms) != "1,host,midsld,endsld,sld,endhost-2,sniext+1,extlen,-10" {
		t.Errorf("format: %s", FormatMarkers(ms))
	}
	if _, err := ParseMarker("bogus+1"); err == nil {
		t.Error("expected error for unknown base")
	}
}

func TestHTTPMarkers(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: sub.example.org\r\nAccept: */*\r\n\r\n")
	l := LayoutOf(req)
	if l.Method != 0 || string(req[l.Host:l.EndHst]) != "sub.example.org" {
		t.Fatalf("%+v", l)
	}
	o, _ := l.Resolve(Marker{Base: "sld"})
	if string(req[o:o+7]) != "example" {
		t.Fatalf("sld at %d", o)
	}
}

func TestFragmentRecord(t *testing.T) {
	rec := sampleHello(t, "www.example.com")
	l := LayoutOf(rec)
	cuts := []int{l.SNIExt + 1, l.Host + 3, 7}
	out, mapOff := FragmentRecord(rec, cuts)
	if len(out) != len(rec)+3*5 {
		t.Fatalf("len %d want %d", len(out), len(rec)+15)
	}
	// reassemble record bodies
	var body []byte
	for p := 0; p < len(out); {
		n := int(out[p+3])<<8 | int(out[p+4])
		if out[p] != 0x16 {
			t.Fatalf("bad record type at %d", p)
		}
		body = append(body, out[p+5:p+5+n]...)
		p += 5 + n
	}
	if !bytes.Equal(body, rec[5:]) {
		t.Fatal("reassembled body differs")
	}
	// the host name must be found at the mapped offset (it is not cut before host+3)
	h := mapOff(l.Host)
	if string(out[h:h+3]) != "www" {
		t.Fatalf("mapped host offset wrong: %q", out[h:h+3])
	}
}
