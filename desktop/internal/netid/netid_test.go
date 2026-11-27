// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package netid

import "testing"

func TestHash(t *testing.T) {
	a, b := Hash("Wi-Fi", "192.168.1.1"), Hash("Wi-Fi", "192.168.0.1")
	if a == b || len(a) != 12 || Hash("ab", "c") == Hash("a", "bc") {
		t.Fatal(a, b)
	}
	_, _ = Current("Rahyab")
}
