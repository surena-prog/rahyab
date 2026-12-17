// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/rahyab/rahyab-core/probe"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/tunnel"
	"github.com/rahyab/rahyab-core/warp"
)

// TestResult is the outcome of testing one strategy.
type TestResult struct {
	Strategy  string        `json:"strategy"`
	Name      string        `json:"name"`
	Transport string        `json:"transport"`
	Endpoint  string        `json:"endpoint,omitempty"`
	OK        bool          `json:"ok"`
	Confirmed bool          `json:"confirmed"`
	Latency   time.Duration `json:"latency_ns,omitempty"`
	Warp      string        `json:"warp,omitempty"`
	Colo      string        `json:"colo,omitempty"`
	Error     string        `json:"error,omitempty"`
}

// ScanOptions controls Scan.
type ScanOptions struct {
	// Quick stops after Want confirmed strategies (default 3). Otherwise
	// every runnable strategy is tested.
	Quick bool
	Want  int
	// Transports / Tags / IDs restrict the candidates.
	Transports []string
	Tags       []string
	IDs        []string
	// Timeout per attempt (default 15s).
	Timeout time.Duration
	// Confirm: a strategy is confirmed after passing twice with fresh
	// connections (default true for Quick).
	Confirm bool
	// NoRecord: do not store results (e.g. another VPN is active and
	// failures would be meaningless).
	NoRecord bool
	OnResult func(TestResult)
}

// candidates orders runnable strategies: known good on this network first,
// then catalog order; controls (plain) last.
func (e *Engine) candidates(f strategy.Filter) []*strategy.Strategy {
	f.Caps = e.caps
	list, _ := strategy.Select(e.strategies(), f)
	known := map[string]int{}
	for i, id := range e.store.Best(e.network()) {
		known[id] = i
	}
	rank := func(s *strategy.Strategy) float64 {
		if i, ok := known[s.ID]; ok {
			return float64(i) - 1e6
		}
		if s.Plain() {
			return 1e6
		}
		return 0
	}
	strategy.Rank(list, rank)
	return list
}

// TestStrategy connects with s inside an in-process network stack (no OS
// VPN involved) and verifies with cdn-cgi/trace that traffic exits through
// WARP.
func (e *Engine) TestStrategy(ctx context.Context, s *strategy.Strategy, ep netip.AddrPort, timeout time.Duration) TestResult {
	r := TestResult{Strategy: s.ID, Name: s.Name, Transport: string(s.Transport)}
	if timeout == 0 {
		timeout = 15 * time.Second
	}
	if err := e.EnsureAccount(ctx, s.Transport); err != nil {
		r.Error = err.Error()
		return r
	}
	if !ep.IsValid() {
		ep = e.endpointFor(s)
	}
	r.Endpoint = ep.String()
	addrs, err := e.addrsFor(s.Transport)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	dev, tnet, err := tunnel.NewNetstack(addrs, tunnel.DefaultDNS, 1280)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	o := upOptions{timeout: timeout}
	if s.Transport == warp.WireGuard && s.Raw == "" {
		// Find a flow the edge answers first (see probePair); without it
		// a test fails on a silent server about a third of the time.
		if pr := probePair(ctx, e.cfg.Dialer, e.Account().WireGuard, ep, s.UDP, min(timeout/3, 4*time.Second)); pr.Err == nil {
			o.wgPort, o.wgRTT = pr.LocalPort, pr.RTT
		} else if ctx.Err() != nil {
			_ = dev.Close()
			r.Error = pr.Err.Error()
			return r
		}
	}
	l, err := e.up(ctx, s, ep, dev, o)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer l.close()
	r.Endpoint = l.endpoint.String()
	tr, err := probe.CheckTrace(ctx, tnet.DialContext, timeout)
	r.Warp, r.Colo, r.Latency = tr.Warp, tr.Colo, tr.Latency
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.OK = true
	return r
}

// Scan tests candidate strategies and records the results for the current
// network. Strategies are tested one at a time: concurrent tests would
// disturb each other through the DPI's flow tables and the root engine.
func (e *Engine) Scan(ctx context.Context, o ScanOptions) ([]TestResult, error) {
	if o.Want == 0 {
		o.Want = 3
	}
	if o.Quick {
		o.Confirm = true
	}
	cands := e.candidates(strategy.Filter{Transports: o.Transports, Tags: o.Tags, OnlyIDs: o.IDs})
	if len(cands) == 0 {
		return nil, errors.New("engine: no runnable strategy matches")
	}
	network := e.network()
	var out []TestResult
	confirmed := 0
	for _, s := range cands {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		e.emit(Event{Type: "test_start", Strategy: s.ID})
		r := e.TestStrategy(ctx, s, netip.AddrPort{}, o.Timeout)
		if r.OK && o.Confirm {
			// second, independent connection, possibly another endpoint
			ep, _ := netip.ParseAddrPort(r.Endpoint)
			r2 := e.TestStrategy(ctx, s, ep, o.Timeout)
			r.Confirmed = r2.OK
			if !r2.OK {
				r.Error = "second check failed: " + r2.Error
			}
		}
		if ctx.Err() != nil {
			return out, ctx.Err() // cancellation must not record a partial confirmation
		}
		if !o.NoRecord {
			if r.OK {
				ep := r.Endpoint
				e.store.Success(network, s.ID, ep, r.Latency, r.Confirmed)
			} else {
				e.store.Failure(network, s.ID, errors.New(r.Error))
			}
		}
		if r.OK {
			e.emit(Event{Type: "test_ok", Strategy: s.ID, Endpoint: r.Endpoint, Message: fmt.Sprintf("%dms confirmed=%v", r.Latency.Milliseconds(), r.Confirmed)})
		} else {
			e.emit(Event{Type: "test_fail", Strategy: s.ID, Endpoint: r.Endpoint, Message: r.Error})
		}
		if o.OnResult != nil {
			o.OnResult(r)
		}
		out = append(out, r)
		if r.OK && (r.Confirmed || !o.Confirm) {
			confirmed++
			if o.Quick && confirmed >= o.Want {
				break
			}
		}
	}
	return out, nil
}

// Best returns the best known strategy for the current network that is
// runnable here, or nil.
func (e *Engine) Best() *strategy.Strategy {
	runnable, _ := e.Strategies()
	ok := map[string]*strategy.Strategy{}
	for _, s := range runnable {
		ok[s.ID] = s
	}
	for _, id := range e.store.Best(e.network()) {
		if s := ok[id]; s != nil {
			return s
		}
	}
	return nil
}

func checkTrace(ctx context.Context, tnet interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}) (probe.Trace, error) {
	return probe.CheckTrace(ctx, tnet.DialContext, 0)
}
