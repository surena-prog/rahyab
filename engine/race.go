// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/netx"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/warp"
)

// Racing: instead of trying candidates one after another (each failure can
// cost a full timeout on a filtered network), up to raceParallel candidates
// are tried at once, started raceStagger apart (or as soon as one fails),
// best-ranked first. The first to finish its handshake wins; the others are
// cancelled. Only the handshake is raced; the winner is then attached to the
// device. Strategies that need the root engine change system-wide packet
// filtering and are therefore never raced.
const (
	raceParallel = 3
	raceStagger  = 1500 * time.Millisecond
)

// prepared is a candidate whose handshake succeeded.
type prepared struct {
	s        *strategy.Strategy
	endpoint netip.AddrPort
	masque   *warp.MasqueSession // MASQUE: the established session
	cancel   context.CancelFunc  // ends the session's context
	took     time.Duration
	wgPort   uint16        // WireGuard: source port that got an answer
	wgRTT    time.Duration // WireGuard: handshake round trip of the probe
}

func (p *prepared) discard() {
	if p.masque != nil {
		p.masque.Close()
	}
	if p.cancel != nil {
		p.cancel()
	}
}

// raceable reports whether s can be tried concurrently with others.
func raceable(s *strategy.Strategy) bool { return s.Raw == "" }

// prepare performs the handshake of s. ctx bounds the lifetime of the
// resulting MASQUE session.
func (e *Engine) prepare(ctx context.Context, s *strategy.Strategy, timeout time.Duration) (*prepared, error) {
	start := time.Now()
	ep := e.endpointFor(s)
	acct := e.Account()
	switch s.Transport {
	case warp.WireGuard:
		if acct.WireGuard == nil {
			return nil, errors.New("no wireguard profile")
		}
		// Handshake probes from throwaway sockets; the tunnel then reuses
		// the source port of the winner. The edge picks a server per flow
		// and some never answer this device, so two flows are probed at
		// once (decoys on each) and a dead pair moves to another endpoint.
		per := min(timeout, 4*time.Second)
		var err error
		for attempt := 0; attempt < 2; attempt++ {
			r := probePair(ctx, e.cfg.Dialer, acct.WireGuard, ep, s.UDP, per)
			if r.Err == nil {
				return &prepared{s: s, endpoint: ep, took: time.Since(start), wgPort: r.LocalPort, wgRTT: r.RTT}, nil
			}
			err = r.Err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			ep = e.nextEndpoint(warp.WireGuard)
		}
		return nil, err
	default:
		if acct.Masque == nil {
			return nil, errors.New("no masque profile")
		}
		m, err := warp.DialMasque(ctx, warp.MasqueDialConfig{
			Profile: acct.Masque, Endpoint: ep, HTTP2: s.Transport == warp.MasqueH2,
			Dialer: e.cfg.Dialer, UDP: s.UDP, TCP: s.TCP, Timeout: timeout,
			OnDecoys: func(st desync.UDPStats) { e.cfg.Logf("%s: %d decoy packets", s.ID, st.Packets) },
		})
		if err != nil {
			return nil, err
		}
		return &prepared{s: s, endpoint: m.Endpoint, masque: m, took: time.Since(start)}, nil
	}
}

// probePair runs two WireGuard probes from different sockets and returns
// the first success (or the last failure).
func probePair(ctx context.Context, d *netx.Dialer, p *warp.WireGuardProfile, ep netip.AddrPort, decoys *desync.UDPPlan, timeout time.Duration) warp.ProbeResult {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	const n = 2
	ch := make(chan warp.ProbeResult, n)
	for range n {
		go func() { ch <- warp.ProbeWireGuard(ctx, d, p, ep, decoys, timeout) }()
	}
	var r warp.ProbeResult
	for range n {
		if r = <-ch; r.Err == nil {
			return r // the loser's socket closes when ctx is cancelled
		}
	}
	return r
}

type raceResult struct {
	idx int
	s   *strategy.Strategy
	p   *prepared
	err error
}

// race runs the handshakes of cands (all raceable) and returns the first
// success. The returned prepared owns a context derived from ss.ctx; the
// caller must hand it to bring or discard it.
func (ss *Session) race(ctx context.Context, cands []*strategy.Strategy, timeout time.Duration) (*prepared, []error) {
	e := ss.e
	results := make(chan raceResult, len(cands))
	cancels := make([]context.CancelFunc, 0, len(cands))
	next, inflight := 0, 0
	var errs []error

	launch := func() {
		s := cands[next]
		next++
		inflight++
		ss.tried[s.ID] = true
		rctx, cancel := context.WithCancel(ss.ctx)
		cancels = append(cancels, cancel)
		ss.setState("connecting", s.ID)
		e.emit(Event{Type: "try", Strategy: s.ID})
		idx := len(cancels) - 1
		go func() {
			p, err := e.prepare(rctx, s, timeout)
			if p != nil {
				p.cancel = cancel
			} else {
				cancel()
			}
			results <- raceResult{idx: idx, s: s, p: p, err: err}
		}()
	}

	stagger := time.NewTimer(0)
	defer stagger.Stop()
	for next < len(cands) || inflight > 0 {
		var tick <-chan time.Time
		if next < len(cands) && inflight < raceParallel {
			tick = stagger.C
		}
		select {
		case <-ctx.Done():
			for _, c := range cancels {
				c()
			}
			go drain(results, inflight)
			return nil, append(errs, ctx.Err())
		case <-tick:
			launch()
			stagger.Reset(raceStagger)
		case r := <-results:
			inflight--
			if r.err == nil {
				for i, c := range cancels {
					if i != r.idx {
						c()
					}
				}
				go drain(results, inflight)
				e.cfg.Logf("race: %s won in %s", r.s.ID, r.p.took.Round(time.Millisecond))
				return r.p, errs
			}
			if !errors.Is(r.err, context.Canceled) {
				e.store.Failure(e.network(), r.s.ID, r.err)
				e.emit(Event{Type: "test_fail", Strategy: r.s.ID, Message: r.err.Error()})
			}
			errs = append(errs, fmt.Errorf("%s: %w", r.s.ID, r.err))
			// A failure frees a slot: start the next one right away.
			if !stagger.Stop() {
				select {
				case <-stagger.C:
				default:
				}
			}
			stagger.Reset(0)
		}
	}
	return nil, errs
}

// drain collects the results of cancelled racers and discards late winners.
func drain(results <-chan raceResult, n int) {
	for ; n > 0; n-- {
		if r := <-results; r.p != nil {
			r.p.discard()
		}
	}
}

// diversify reorders ranked candidates so that the best one of every other
// transport follows the overall best: when a whole transport is filtered
// (all of QUIC, say), its strategies would otherwise fill every racing slot
// until they time out. Order within a transport is kept.
func diversify(cands []*strategy.Strategy) []*strategy.Strategy {
	if len(cands) < 3 {
		return cands
	}
	out := make([]*strategy.Strategy, 0, len(cands))
	used := make(map[*strategy.Strategy]bool, len(cands))
	seen := map[warp.Transport]bool{}
	out = append(out, cands[0])
	used[cands[0]] = true
	seen[cands[0].Transport] = true
	for _, s := range cands[1:] {
		if !seen[s.Transport] {
			seen[s.Transport] = true
			out = append(out, s)
			used[s] = true
		}
	}
	for _, s := range cands {
		if !used[s] {
			out = append(out, s)
		}
	}
	return out
}
