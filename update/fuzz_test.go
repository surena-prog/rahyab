// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package update

import (
	"testing"
)

// Bundles are fetched from mirrors that may be hostile: verification must
// reject garbage without panicking, and never accept unsigned data.
func FuzzVerify(f *testing.F) {
	priv, pub, err := GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	v, err := NewVerifier(pub)
	if err != nil {
		f.Fatal(err)
	}
	good, err := Sign(&Bundle{Version: 7, Strategies: "a | b | h2 | - | ir"}, priv)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"payload":"","sig":"","key":""}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := v.Verify(data, 0)
		if err != nil {
			return
		}
		if b == nil {
			t.Fatal("nil bundle without error")
		}
		// Only the signed payload can verify (JSON re-encodings of the
		// envelope are fine, but the content must be what we signed).
		if b.Version != 7 || b.Strategies != "a | b | h2 | - | ir" {
			t.Fatalf("accepted a bundle we never signed: %+v", b)
		}
	})
}
