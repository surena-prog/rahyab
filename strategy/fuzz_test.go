// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package strategy

import (
	"strings"
	"testing"
)

// Catalog lines come from signed bundles but also from user-edited custom
// strategies: parsing must never panic, and String must round-trip.
func FuzzParseLine(f *testing.F) {
	for _, line := range strings.Split(catalogText, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			f.Add(line)
		}
	}
	f.Add("x | y | h2 | split:pos=1,midsld+1 | ir")
	f.Add("x | y | wg | fake:blob=rnd@10:repeats=999999999 | ir")
	f.Add("x | y | h2 | tlsrec:pos=sniext+-1 | ")
	f.Fuzz(func(t *testing.T, line string) {
		s, err := ParseLine(line)
		if err != nil {
			return
		}
		again, err := ParseLine(s.String())
		if err != nil {
			t.Fatalf("String() of %q does not parse: %q: %v", line, s.String(), err)
		}
		if again.String() != s.String() {
			t.Fatalf("round trip: %q != %q", again.String(), s.String())
		}
	})
}
