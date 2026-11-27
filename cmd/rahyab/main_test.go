// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package main

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rahyab/rahyab-core/routing"
	"github.com/rahyab/rahyab-core/update"
)

func keys(t *testing.T) (priv, pub string) {
	var out bytes.Buffer
	if err := offline(&out, "keygen", nil); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if v, ok := strings.CutPrefix(l, "public:"); ok {
			pub = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(l, "private:"); ok {
			priv = strings.TrimSpace(v)
		}
	}
	if priv == "" || pub == "" {
		t.Fatalf("keygen output: %q", out.String())
	}
	return
}

func TestSignAndUpdateFile(t *testing.T) {
	priv, pub := keys(t)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key")
	_ = os.WriteFile(keyFile, []byte(priv+"\n"), 0o600)
	cat := filepath.Join(dir, "cat.txt")
	_ = os.WriteFile(cat, []byte("only-h2 | test | h2 | tlsrec:pos=sniext+1 | ir\n"), 0o644)
	rules := filepath.Join(dir, "rules.txt")
	_ = os.WriteFile(rules, []byte("direct suffix:ir\ndefault proxy\n"), 0o644)
	bundle := filepath.Join(dir, "bundle.json")

	err := offline(os.Stdout, "sign", []string{"-key", keyFile, "-version", "7", "-strategies", cat, "-rules", rules,
		"-endpoints", "masque-h2=162.159.198.2:443", "-notes", "hi", "-o", bundle})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(bundle)
	v, _ := update.NewVerifier(pub)
	b, err := v.Verify(data, 0)
	if err != nil {
		t.Fatal(err)
	}
	if b.Version != 7 || b.Endpoints["masque-h2"] == "" || !strings.Contains(b.Rules, "suffix:ir") {
		t.Fatalf("bundle %+v", b)
	}

	// Bad catalogs / rules are refused.
	bad := filepath.Join(dir, "bad.txt")
	_ = os.WriteFile(bad, []byte("x | y | nope | ??? | ir\n"), 0o644)
	if err := offline(os.Stdout, "sign", []string{"-key", keyFile, "-strategies", bad}); err == nil {
		t.Error("broken catalog signed")
	}
	_ = os.WriteFile(bad, []byte("teleport everything\n"), 0o644)
	if err := offline(os.Stdout, "sign", []string{"-key", keyFile, "-rules", bad}); err == nil {
		t.Error("broken rules signed")
	}
	if err := offline(os.Stdout, "sign", []string{"-key", keyFile, "-endpoints", "masque-h3=nothing"}); err == nil {
		t.Error("bad endpoint signed")
	}

	// Install through the CLI path.
	g := globals{data: filepath.Join(dir, "state"), network: "t", updateKeys: pub, noRaw: true}
	if err := run(context.Background(), g, "update", []string{"-file", bundle}); err != nil {
		t.Fatal(err)
	}
	e, err := newEngine(g)
	if err != nil {
		t.Fatal(err)
	}
	if e.CatalogVersion() != 7 {
		t.Fatalf("version %d", e.CatalogVersion())
	}
	if list, _ := e.Strategies(); len(list) != 1 || list[0].ID != "only-h2" {
		t.Fatalf("strategies %v", list)
	}
	// -split ir now uses the bundle's rules.
	r, err := loadRules(e, "ir", "", "")
	if err != nil || r.Decide("digikala.ir") != routing.Direct || r.Decide("example.com") != routing.Proxy {
		t.Fatalf("rules %v", err)
	}
	// Without keys, imports are refused.
	g.updateKeys = ""
	if err := run(context.Background(), g, "update", []string{"-file", bundle}); err == nil {
		t.Error("import without trusted keys")
	}
}

func TestLoadRules(t *testing.T) {
	e, err := newEngine(globals{data: t.TempDir(), network: "t", noRaw: true})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := loadRules(e, "", "", ""); r != nil || err != nil {
		t.Fatal("no split expected")
	}
	r, err := loadRules(e, "ir", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Decide("shaparak.ir") != routing.Direct || r.Decide("google.com") != routing.Proxy {
		t.Error("built-in Iran rules")
	}
	r, err = loadRules(e, "ir", "", "block keyword:ads;default direct")
	if err != nil {
		t.Fatal(err)
	}
	if r.Decide("ads.example.com") != routing.Block || r.Decide("google.com") != routing.Direct {
		t.Error("inline rules")
	}
	if _, err := loadRules(e, "mars", "", ""); err == nil {
		t.Error("unknown split mode accepted")
	}
}

func TestRoutes(t *testing.T) {
	var out bytes.Buffer
	if err := offline(&out, "routes", []string{"-count", "-max", "600"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "ipv4=") {
		t.Fatal(out.String())
	}
	out.Reset()
	if err := offline(&out, "routes", []string{"-no-ipv6", "-exclude", "162.159.198.0/24"}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(out.String())
	if len(lines) == 0 || len(lines) > 700 {
		t.Fatalf("%d routes", len(lines))
	}
	warp := netip.MustParseAddr("162.159.198.1")
	tehran := netip.MustParseAddr("2.144.0.1") // MCI space, direct
	google := netip.MustParseAddr("8.8.8.8")
	var inWarp, inTehran, inGoogle bool
	for _, l := range lines {
		p := netip.MustParsePrefix(l)
		if !p.Addr().Is4() {
			t.Fatalf("IPv6 route with -no-ipv6: %s", p)
		}
		inWarp = inWarp || p.Contains(warp)
		inTehran = inTehran || p.Contains(tehran)
		inGoogle = inGoogle || p.Contains(google)
	}
	if inWarp || inTehran || !inGoogle {
		t.Fatalf("warp=%v tehran=%v google=%v", inWarp, inTehran, inGoogle)
	}
}

func TestOfflineCommandsNeedNoState(t *testing.T) {
	if err := run(context.Background(), globals{data: t.TempDir(), network: "t", noRaw: true}, "caps", nil); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), globals{data: t.TempDir(), network: "t", noRaw: true}, "nope", nil); err == nil {
		t.Fatal("unknown command accepted")
	}
}
