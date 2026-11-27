// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package probe

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseTrace(t *testing.T) {
	tr := ParseTrace(strings.NewReader("fl=1\nip=104.28.1.1\ncolo=FRA\nloc=DE\nwarp=on\n"))
	if !tr.OK() || tr.Colo != "FRA" || tr.IP != "104.28.1.1" {
		t.Fatalf("%+v", tr)
	}
	if ParseTrace(strings.NewReader("warp=off\n")).OK() {
		t.Fatal("warp=off must not be OK")
	}
}

func TestStoreRanking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.json")
	s, _ := OpenStore(path)
	s.Success("mci", "a", "1.1.1.1:443", 300*time.Millisecond, true)
	s.Success("mci", "b", "1.1.1.1:443", 100*time.Millisecond, false)
	s.Success("mci", "c", "1.1.1.1:443", 120*time.Millisecond, true)
	s.Failure("mci", "c", errors.New("x"))
	s.Failure("mci", "d", errors.New("never worked"))
	best := s.Best("mci")
	if strings.Join(best, ",") != "a,b,c" {
		t.Fatalf("order %v", best)
	}
	s2, _ := OpenStore(path)
	if r := s2.Get("mci", "a"); r == nil || !r.Confirmed || r.Endpoint != "1.1.1.1:443" {
		t.Fatalf("persisted %+v", r)
	}
	if len(s2.Best("irancell")) != 0 {
		t.Fatal("networks must be independent")
	}
}
