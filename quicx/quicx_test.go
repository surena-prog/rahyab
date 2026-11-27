// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package quicx

import (
	"os"
	"testing"

	"github.com/rahyab/rahyab-core/tlsx"
)

func TestBuildAndParseInitial(t *testing.T) {
	ch := tlsx.BuildClientHello(tlsx.HelloOptions{SNI: "www.aparat.com", ALPN: []string{"h3"}, QUIC: true})
	pkt, err := BuildInitial(ch, InitialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) != MinInitialSize {
		t.Fatalf("size %d", len(pkt))
	}
	in, err := ParseInitial(pkt)
	if err != nil {
		t.Fatal(err)
	}
	h, err := tlsx.ParseClientHello(in.Crypto)
	if err != nil || h.Host != "www.aparat.com" {
		t.Fatalf("%v %+v", err, h)
	}
}

// The zapret2 blob was produced by a real QUIC stack; decrypting it checks
// our key schedule and header protection against an independent implementation.
func TestParseForeignInitial(t *testing.T) {
	b, err := os.ReadFile("../blobs/data/quic_initial_www_google_com.bin")
	if err != nil {
		t.Skip(err)
	}
	in, err := ParseInitial(b)
	if err != nil {
		t.Fatal(err)
	}
	h, err := tlsx.ParseClientHello(in.Crypto)
	if err != nil || h.Host != "www.google.com" {
		t.Fatalf("%v %+v", err, h)
	}
}
