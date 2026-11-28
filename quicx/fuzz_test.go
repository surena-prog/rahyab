// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package quicx

import (
	"bytes"
	"testing"

	"github.com/rahyab/rahyab-core/tlsx"
)

// ParseInitial reads attacker-controlled datagrams (tests and the censor
// lab parse foreign Initials): it must never panic.
func FuzzParseInitial(f *testing.F) {
	hello := tlsx.BuildClientHello(tlsx.HelloOptions{SNI: "consumer-masque.cloudflareclient.com", ALPN: []string{"h3"}, QUIC: true})
	pkt, err := BuildInitial(hello, InitialOptions{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pkt)
	f.Add(pkt[:40])
	f.Fuzz(func(t *testing.T, b []byte) {
		in, err := ParseInitial(b)
		if err != nil {
			return
		}
		if len(in.DCID) > 20 || len(in.SCID) > 20 {
			t.Fatalf("cid too long: %d/%d", len(in.DCID), len(in.SCID))
		}
		if bytes.Equal(b, pkt) && !bytes.HasPrefix(in.Crypto, hello) {
			t.Fatal("crypto mismatch")
		}
	})
}
