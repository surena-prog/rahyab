// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/update"
	"github.com/rahyab/rahyab-core/warp"
)

const testCatalog = "h3-only | test catalog | h3 | fake:blob=quic@x.com | ir\n"

func TestCatalogImportAndUpdate(t *testing.T) {
	priv, pub, err := update.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caps := strategy.Capabilities{UDPTTL: true}
	cfg := Config{DataDir: dir, Caps: &caps, NetworkID: "n", UpdateKeys: []string{pub}, Logf: t.Logf}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if v := e.CatalogVersion(); v != 0 {
		t.Fatalf("version %d", v)
	}
	builtIn, _ := e.Strategies()

	b1, _ := update.Sign(&update.Bundle{Version: 1, Issued: time.Now(), Strategies: testCatalog,
		Rules: "direct geoip:ir\ndefault proxy", Endpoints: map[string]string{string(warp.MasqueH3): "1.2.3.4:443"}}, priv)
	if _, err := e.ImportCatalog(b1); err != nil {
		t.Fatal(err)
	}
	list, _ := e.Strategies()
	if len(list) != 1 || list[0].ID != "h3-only" || len(builtIn) < 5 {
		t.Fatalf("catalog not applied: %d (built-in %d)", len(list), len(builtIn))
	}
	if !strings.Contains(e.Rules(), "geoip:ir") {
		t.Fatal("rules not applied")
	}
	if ep := e.nextEndpoint(warp.MasqueH3); ep != netip.MustParseAddrPort("1.2.3.4:443") {
		t.Fatalf("endpoint %v", ep)
	}
	if _, err := e.ImportCatalog(b1); !errors.Is(err, update.ErrOld) {
		t.Fatalf("replay accepted: %v", err)
	}

	// Persisted across restarts.
	e2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e2.CatalogVersion() != 1 {
		t.Fatal("bundle not persisted")
	}

	// Fetch from mirrors: first one dead, second serves v2.
	b2, _ := update.Sign(&update.Bundle{Version: 2, Issued: time.Now()}, priv)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(b2) }))
	defer srv.Close()
	e2.cfg.UpdateURLs = []string{"http://127.0.0.1:1/x", srv.URL}
	if _, err := e2.UpdateCatalog(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if list, _ := e2.Strategies(); e2.CatalogVersion() != 2 || len(list) != len(builtIn) {
		t.Fatalf("v2: version %d strategies %d", e2.CatalogVersion(), len(list))
	}
	if _, err := e2.UpdateCatalog(context.Background(), nil); !errors.Is(err, update.ErrOld) {
		t.Fatalf("want ErrOld, got %v", err)
	}

	// Untrusted key.
	other, _, _ := update.GenerateKey()
	b3, _ := update.Sign(&update.Bundle{Version: 9, Issued: time.Now()}, other)
	if _, err := e2.ImportCatalog(b3); !errors.Is(err, update.ErrUntrusted) {
		t.Fatalf("want ErrUntrusted, got %v", err)
	}
}

func TestSummarize(t *testing.T) {
	s := summarize([]Check{
		{Name: "dns", Verdict: "dns_poisoned"},
		{Name: "quic"}, {Name: "quic"},
		{Name: "tls_masque_h2", Verdict: "reset"},
	})
	all := strings.Join(s, "\n")
	for _, want := range []string{"poisoned", "UDP/QUIC", "SNI"} {
		if !strings.Contains(all, want) {
			t.Errorf("summary misses %q:\n%s", want, all)
		}
	}
	if s := summarize([]Check{{Name: "quic", OK: true}}); !strings.Contains(s[0], "QUIC reaches") {
		t.Error(s)
	}
}
