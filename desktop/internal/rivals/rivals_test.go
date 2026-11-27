// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package rivals

import "testing"

func TestMatch(t *testing.T) {
	got := Match([]string{
		"System", "explorer.exe", "GoodbyeDPI.exe", "goodbyedpi.exe", "winws.exe",
		"C:\\Tools\\xray.exe", "warp-svc.exe", "rahyab.exe", "clash-verge.exe", "torch.exe",
		"Shroudly Helper.exe",
	}, "rahyab.exe")
	want := map[string]Kind{
		"GoodbyeDPI": DPI, "zapret / winws": DPI, "Shroudly": DPI,
		"Xray / V2Ray": Proxy, "Clash": Proxy, "Cloudflare WARP": VPN,
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for _, r := range got {
		if want[r.Name] != r.Kind {
			t.Errorf("unexpected %+v", r)
		}
	}
	if got[0].Kind != DPI {
		t.Errorf("not sorted by kind: %+v", got)
	}
}

func TestDetectRuns(t *testing.T) {
	if _, err := Detect(); err != nil {
		t.Fatal(err)
	}
}
