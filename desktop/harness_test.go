// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package main

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// TestBackendLive drives the desktop backend without a UI: onboarding,
// connect in proxy mode (system proxy on), a request through the local
// HTTP proxy, disconnect. It needs the real network, so it only runs with
// RAHYAB_LIVE=1 (used to check Windows builds under Wine, and on CI hosts
// that can reach Cloudflare).
func TestBackendLive(t *testing.T) {
	if os.Getenv("RAHYAB_LIVE") != "1" {
		t.Skip("set RAHYAB_LIVE=1")
	}
	dir := t.TempDir()
	if d := os.Getenv("RAHYAB_LIVE_DIR"); d != "" {
		dir = d
	}
	b, err := NewBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Shutdown()
	s := b.GetSettings()
	s.TOSAccepted = true
	if p := os.Getenv("RAHYAB_LIVE_PROTOCOL"); p != "" {
		s.Protocol = p
	}
	if _, err := b.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	t.Logf("info: %+v", b.GetInfo())
	start := time.Now()
	err = b.Connect()
	for _, l := range b.Logs() {
		t.Log(l)
	}
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	st := b.GetState()
	t.Logf("connected in %v: %+v", time.Since(start), st)
	pu, _ := url.Parse("http://" + st.HTTP)
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	rsp, err := c.Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		t.Fatalf("through proxy: %v", err)
	}
	body, _ := io.ReadAll(rsp.Body)
	_ = rsp.Body.Close()
	if !strings.Contains(string(body), "warp=on") {
		t.Fatalf("not through WARP:\n%s", body)
	}
	// The PAC file is what the system proxy points at.
	rsp, err = http.Get("http://" + st.HTTP + "/proxy.pac")
	if err == nil {
		pac, _ := io.ReadAll(rsp.Body)
		_ = rsp.Body.Close()
		t.Logf("pac %d:\n%s", rsp.StatusCode, pac)
	}
	b.Disconnect()
	if got := b.GetState().State; got != "stopped" {
		t.Fatalf("state after disconnect: %s", got)
	}
	if b.sys.Pending() {
		t.Fatal("system proxy not restored")
	}
}
