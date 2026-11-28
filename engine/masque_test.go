// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package engine

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/internal/masquetest"
	"github.com/rahyab/rahyab-core/probe"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/warp"
)

func newMasqueEngine(t *testing.T) (*Engine, *masquetest.Server) {
	t.Helper()
	srv, err := masquetest.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	probe.TraceURL = srv.TraceURL
	dir := t.TempDir()
	if err := (&warp.Account{Masque: srv.Profile}).Save(filepath.Join(dir, "account.json")); err != nil {
		t.Fatal(err)
	}
	caps := strategy.Capabilities{UDPTTL: desync.CanSetUDPTTL(), TCPTTL: desync.CanSetTCPTTL(), OOB: desync.CanSendOOB()}
	e, err := New(Config{
		DataDir: dir, Caps: &caps, NetworkID: "masque-net",
		Endpoints: map[warp.Transport][]netip.AddrPort{warp.MasqueH3: {srv.H3}, warp.MasqueH2: {srv.H2}},
		Logf:      t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e, srv
}

// Every runnable MASQUE strategy (H3 decoys, H2 ClientHello desync) must
// produce a working tunnel against a real QUIC/TLS stack.
func TestScanAllMasqueStrategies(t *testing.T) {
	e, srv := newMasqueEngine(t)
	res, err := e.Scan(context.Background(), ScanOptions{Transports: []string{"masque-h3", "masque-h2"}, Timeout: 8 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) < 10 {
		t.Fatalf("only %d strategies tested", len(res))
	}
	for _, r := range res {
		if !r.OK {
			t.Errorf("%s (%s): %s", r.Strategy, r.Transport, r.Error)
		} else {
			t.Logf("%-16s ok %v", r.Strategy, r.Latency)
		}
	}
	if srv.Sessions.Load() < int32(len(res)) {
		t.Fatalf("sessions %d < %d", srv.Sessions.Load(), len(res))
	}
}

func TestConnectMasqueSOCKSAuto(t *testing.T) {
	e, _ := newMasqueEngine(t)
	ss, err := e.Connect(context.Background(), ConnectOptions{Transports: []string{"masque-h3", "masque-h2"}, SOCKSAddr: "127.0.0.1:0", Verify: true, Timeout: 8 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	st := ss.Status()
	if st.State != "connected" || !strings.HasPrefix(st.Transport, "masque") {
		t.Fatalf("%+v", st)
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: ss.tnet.DialContext}}
	resp, err := hc.Get(probe.TraceURL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "warp=on") {
		t.Fatalf("%q", b)
	}
	if rx, tx := ss.Status().RX, ss.Status().TX; rx == 0 || tx == 0 {
		t.Fatalf("stats rx=%d tx=%d", rx, tx)
	}
}

// Over HTTP/2 the edge sometimes answers with a host that is not the MASQUE
// service (another key): the dialer reconnects instead of failing.
func TestMasqueH2WrongBackendRetry(t *testing.T) {
	e, srv := newMasqueEngine(t)
	s := e.byID("h2-plain")
	if s == nil {
		t.Skip("no h2-plain strategy")
	}
	srv.WrongH2.Store(3)
	if r := e.TestStrategy(context.Background(), s, netip.AddrPort{}, 8*time.Second); !r.OK {
		t.Fatalf("after 3 wrong backends: %s", r.Error)
	}
	srv.WrongH2.Store(100)
	r := e.TestStrategy(context.Background(), s, netip.AddrPort{}, 8*time.Second)
	if r.OK || !strings.Contains(r.Error, "not the MASQUE backend") {
		t.Fatalf("always wrong: %+v", r)
	}
}
