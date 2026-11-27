// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package blobs

import "testing"

func TestSpecs(t *testing.T) {
	for _, spec := range []string{"quic_google", "tls_google", "stun", "dns", "dtls", "wg_init", "quic_short",
		"quic@www.aparat.com", "tls@digikala.com", "rnd@40-120", "rnd@16", "zero@8", "hex@deadbeef"} {
		src, err := Parse(spec)
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		if b := src.Next(); len(b) == 0 {
			t.Fatalf("%s: empty", spec)
		}
	}
	for _, bad := range []string{"", "nope", "rnd@0", "hex@zz", "rnd@10-5"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
