// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package engine

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/warp"
)

func TestDiversify(t *testing.T) {
	mk := func(id string, tr warp.Transport) *strategy.Strategy {
		return &strategy.Strategy{ID: id, Transport: tr}
	}
	in := []*strategy.Strategy{
		mk("h3a", warp.MasqueH3), mk("h3b", warp.MasqueH3), mk("h3c", warp.MasqueH3),
		mk("h2a", warp.MasqueH2), mk("h3d", warp.MasqueH3), mk("wga", warp.WireGuard), mk("h2b", warp.MasqueH2),
	}
	got := diversify(in)
	want := []string{"h3a", "h2a", "wga", "h3b", "h3c", "h3d", "h2b"}
	if len(got) != len(want) {
		t.Fatalf("len %d", len(got))
	}
	for i := range want {
		if got[i].ID != want[i] {
			t.Fatalf("pos %d: %s, want %s (all: %v)", i, got[i].ID, want[i], ids(got))
		}
	}
}

func ids(l []*strategy.Strategy) (out []string) {
	for _, s := range l {
		out = append(out, s.ID)
	}
	return
}

// With QUIC black-holed, auto mode must not wait for every HTTP/3 strategy
// to time out before trying HTTP/2.
func TestConnectRacesPastBlackhole(t *testing.T) {
	e, srv := newMasqueEngine(t)
	hole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer hole.Close()
	go func() { // swallow everything
		b := make([]byte, 2048)
		for {
			if _, _, err := hole.ReadFrom(b); err != nil {
				return
			}
		}
	}()
	e.cfg.Endpoints = map[warp.Transport][]netip.AddrPort{
		warp.MasqueH3: {hole.LocalAddr().(*net.UDPAddr).AddrPort()},
		warp.MasqueH2: {srv.H2},
	}
	e.resetRotators()

	start := time.Now()
	ss, err := e.Connect(context.Background(), ConnectOptions{
		Transports: []string{"masque-h3", "masque-h2"}, SOCKSAddr: "127.0.0.1:0", Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	took := time.Since(start)
	st := ss.Status()
	if st.Transport != string(warp.MasqueH2) {
		t.Fatalf("connected over %s", st.Transport)
	}
	if took > 6*time.Second {
		t.Fatalf("took %s: racing did not skip the black hole", took)
	}
	t.Logf("connected with %s in %s", st.Strategy, took.Round(time.Millisecond))
}
