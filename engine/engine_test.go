// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package engine

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/rahyab/rahyab-core/internal/wgtest"
	"github.com/rahyab/rahyab-core/probe"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/tunnel"
	"github.com/rahyab/rahyab-core/warp"
)

func newTestEngine(t *testing.T) (*Engine, *wgtest.Server) {
	t.Helper()
	srv, err := wgtest.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	probe.TraceURL = srv.TraceURL
	dir := t.TempDir()
	acct := &warp.Account{WireGuard: srv.Profile}
	if err := acct.Save(filepath.Join(dir, "account.json")); err != nil {
		t.Fatal(err)
	}
	caps := strategy.Capabilities{UDPTTL: true}
	e, err := New(Config{
		DataDir:   dir,
		Caps:      &caps,
		NetworkID: "test-net",
		Endpoints: map[warp.Transport][]netip.AddrPort{warp.WireGuard: {srv.Endpoint}},
		Custom:    "broken | dead endpoint | wg | fake:blob=rnd@10:repeats=1 | test",
		Logf:      t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, srv
}

func TestNetworkIDConcurrentAccess(t *testing.T) {
	e, err := New(Config{DataDir: t.TempDir(), NetworkID: "initial"})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.NetworkID(); got != "initial" {
		t.Fatalf("initial network id = %q", got)
	}

	const iterations = 500
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			id := "wifi-a"
			if i%2 == 0 {
				id = "wifi-b"
			}
			e.SetNetworkID(id)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			switch got := e.NetworkID(); got {
			case "initial", "wifi-a", "wifi-b":
			default:
				t.Errorf("unexpected network id %q", got)
			}
		}
	}()
	wg.Wait()
}

func TestSessionErrConcurrentWithFinish(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ss := &Session{
		ctx:    ctx,
		cancel: cancel,
		o:      ConnectOptions{OnState: func(string, string) {}},
		done:   make(chan struct{}),
	}
	want := errors.New("session stopped unexpectedly")

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ss.Done():
					return
				default:
					_ = ss.Err()
				}
			}
		}()
	}
	ss.finish(want)
	wg.Wait()
	if got := ss.Err(); got != want {
		t.Fatalf("Err() = %v, want %v", got, want)
	}
}

func TestMonitorToleratesClosedSessionLink(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ss := &Session{
		ctx:    ctx,
		cancel: cancel,
		o:      ConnectOptions{HealthInterval: time.Millisecond, OnState: func(string, string) {}},
	}
	done := make(chan struct{})
	go func() {
		ss.monitor()
		close(done)
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("monitor did not stop after cancellation")
	}
}

func TestScanEndpointsRejectsUnsafeLimits(t *testing.T) {
	e := &Engine{}
	for _, tc := range []struct {
		n, concurrency int
	}{
		{n: 0, concurrency: 1},
		{n: -1, concurrency: 1},
		{n: 10_001, concurrency: 1},
		{n: 1, concurrency: 257},
	} {
		if _, err := e.ScanEndpoints(context.Background(), tc.n, tc.concurrency, ""); err == nil {
			t.Errorf("ScanEndpoints(%d, %d) accepted unsafe limits", tc.n, tc.concurrency)
		}
	}
}

func TestScanEndpointsReportsCancellation(t *testing.T) {
	e, _ := newTestEngine(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := e.ScanEndpoints(ctx, 4, 2, "")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanEndpoints error = %v, want context.Canceled", err)
	}
}

func TestScanQuickWireGuard(t *testing.T) {
	e, _ := newTestEngine(t)
	res, err := e.Scan(context.Background(), ScanOptions{Quick: true, Want: 2, Transports: []string{"wireguard"}, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ok := 0
	for _, r := range res {
		t.Logf("%s ok=%v confirmed=%v %v %s", r.Strategy, r.OK, r.Confirmed, r.Latency, r.Error)
		if r.OK && r.Confirmed {
			ok++
		}
	}
	if ok != 2 {
		t.Fatalf("confirmed %d", ok)
	}
	best := e.Best()
	if best == nil || best.Transport != warp.WireGuard {
		t.Fatalf("best %v", best)
	}
	// results are remembered per network
	if len(e.Store().Best("test-net")) < 2 || len(e.Store().Best("other")) != 0 {
		t.Fatal("store")
	}
}

func TestConnectSOCKS(t *testing.T) {
	e, _ := newTestEngine(t)
	ss, err := e.Connect(context.Background(), ConnectOptions{Strategy: "wg-junk-dns", SOCKSAddr: "127.0.0.1:0", Verify: true, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	if st := ss.Status(); st.State != "connected" || st.Strategy != "wg-junk-dns" {
		t.Fatalf("%+v", st)
	}
	addr := ss.SOCKSAddr()
	d, _ := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: d.(proxy.ContextDialer).DialContext}}
	resp, err := hc.Get(probe.TraceURL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "warp=on") {
		t.Fatalf("%q", b)
	}
	if w, err := ss.Verify(context.Background()); err != nil || w != "on" {
		t.Fatal(w, err)
	}
}

// TUN mode: a netstack plays the OS TUN; failover swaps links on the same device.
func TestConnectTUNAndFailover(t *testing.T) {
	e, _ := newTestEngine(t)
	osTun, osNet, err := tunnel.NewNetstack([]netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := e.Connect(context.Background(), ConnectOptions{Device: osTun, Strategy: "wg-junk-rnd5", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	get := func() {
		t.Helper()
		hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: osNet.DialContext}}
		resp, err := hc.Get(probe.TraceURL)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), "warp=on") {
			t.Fatalf("%q", b)
		}
	}
	get()
	ss.o.AutoFailover = true
	if !ss.failover("wg-junk-rnd5") {
		t.Fatal("failover failed")
	}
	if st := ss.Status(); st.Strategy == "wg-junk-rnd5" {
		t.Fatalf("still on failing strategy: %+v", st)
	}
	get()
}
