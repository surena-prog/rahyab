// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package mobile

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

type cb struct {
	mu     sync.Mutex
	events []string
}

func (c *cb) OnEvent(s string)        { c.mu.Lock(); c.events = append(c.events, s); c.mu.Unlock() }
func (c *cb) OnState(state, d string) {}
func (c *cb) Log(string)              {}

func TestCoreBasics(t *testing.T) {
	core, err := NewCore(t.TempDir(), "test", "x | X | h2 | split:pos=2 | test", nil, &cb{})
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Runnable []struct{ ID string } `json:"runnable"`
	}
	if err := json.Unmarshal([]byte(core.Strategies()), &st); err != nil || len(st.Runnable) < 10 {
		t.Fatal(err, len(st.Runnable))
	}
	found := false
	for _, s := range st.Runnable {
		found = found || s.ID == "custom-x"
	}
	if !found {
		t.Fatal("custom strategy missing")
	}
	if !strings.Contains(core.Status(), `"stopped"`) || core.Account() != "{}" {
		t.Fatal(core.Status(), core.Account())
	}
	if _, err := core.Addresses("masque"); err == nil {
		t.Fatal("addresses without account must fail")
	}
}

func TestSplitAndRoutes(t *testing.T) {
	core, err := NewCoreWithOptions(`{"data_dir":"`+t.TempDir()+`","network_id":"t","split":"ir"}`, nil, &cb{})
	if err != nil {
		t.Fatal(err)
	}
	if core.Decide("digikala.com") != "direct" || core.Decide("google.com") != "proxy" {
		t.Fatal("ir split", core.Decide("digikala.com"))
	}
	var r struct {
		V4, V6 []string
		Split  bool
	}
	s, err := core.TUNRoutes(600, "", false)
	if err != nil || json.Unmarshal([]byte(s), &r) != nil {
		t.Fatal(err, s)
	}
	if !r.Split || len(r.V4) < 10 || len(r.V4)+len(r.V6) > 700 {
		t.Fatalf("routes: split=%v v4=%d v6=%d", r.Split, len(r.V4), len(r.V6))
	}
	if err := core.SetSplit("custom", "block keyword:ads\ndefault proxy"); err != nil {
		t.Fatal(err)
	}
	if core.Decide("ads.x.com") != "block" || !strings.Contains(core.Rules(), "keyword:ads") {
		t.Fatal("custom rules")
	}
	if err := core.SetSplit("custom", "nonsense here"); err == nil {
		t.Fatal("bad rules accepted")
	}
	_ = core.SetSplit("none", "")
	s, _ = core.TUNRoutes(600, "", true)
	if s != `{"v4":["0.0.0.0/0"],"v6":[],"split":false}` {
		t.Fatal(s)
	}
	if _, err := core.ImportCatalog("{}"); err == nil {
		t.Fatal("import without keys")
	}
}
