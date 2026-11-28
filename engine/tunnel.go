// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/rawengine"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/tunnel"
	"github.com/rahyab/rahyab-core/warp"
)

// link is one running tunnel for one strategy.
type link struct {
	strategy *strategy.Strategy
	endpoint netip.AddrPort
	masque   *tunnel.Masque
	wg       *tunnel.WireGuard
	shared   *tunnel.SharedDevice // WireGuard: survives per-attempt devices
	raw      *rawengine.Engine
	started  time.Time
	cancel   context.CancelFunc // context of a session handed over by the race
}

func (l *link) close() {
	if l.masque != nil {
		l.masque.Close()
	}
	if l.wg != nil {
		l.wg.Close()
	}
	if l.shared != nil {
		_ = l.shared.Close()
	}
	if l.raw != nil {
		_ = l.raw.Stop()
	}
	if l.cancel != nil {
		l.cancel()
	}
}

// failed is closed when the link cannot recover by itself.
func (l *link) healthy() error {
	if l.masque != nil {
		select {
		case <-l.masque.Done():
			if err := l.masque.Err(); err != nil {
				return err
			}
			return errors.New("masque tunnel stopped")
		default:
		}
	}
	if l.wg != nil {
		hs := l.wg.LastHandshake()
		// WireGuard re-handshakes every 2 minutes while traffic flows.
		if hs.IsZero() && time.Since(l.started) > 20*time.Second {
			return errors.New("wireguard: no handshake")
		}
		if !hs.IsZero() && time.Since(hs) > 3*time.Minute+30*time.Second {
			return fmt.Errorf("wireguard: last handshake %s ago", time.Since(hs).Round(time.Second))
		}
	}
	return nil
}

// addrsFor returns the interface addresses of the device used by t.
func (e *Engine) addrsFor(t warp.Transport) ([]netip.Addr, error) {
	acct := e.Account()
	var v4, v6 string
	if t == warp.WireGuard {
		if acct.WireGuard == nil {
			return nil, errors.New("no wireguard profile")
		}
		v4, v6 = acct.WireGuard.AddrV4, acct.WireGuard.AddrV6
	} else {
		if acct.Masque == nil {
			return nil, errors.New("no masque profile")
		}
		v4, v6 = acct.Masque.AddrV4, acct.Masque.AddrV6
	}
	var list []string
	for _, a := range []string{v4, v6} {
		if a != "" {
			list = append(list, a)
		}
	}
	if len(list) == 0 {
		list = []string{"172.16.0.2"}
	}
	return tunnel.ParseAddrs(list...)
}

// Addresses returns the interface addresses for a transport, for the
// platform to configure its TUN (Android VpnService.Builder, Windows wintun).
func (e *Engine) Addresses(t warp.Transport) ([]string, error) {
	a, err := e.addrsFor(t)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(a))
	for i, x := range a {
		out[i] = x.String()
	}
	return out, nil
}

type upOptions struct {
	reconnect bool          // MASQUE: reconnect in background (connect mode)
	timeout   time.Duration // first connection
	onState   tunnel.StateFunc
	// first is a MASQUE session already established by the race; it is
	// used for the first connection instead of dialing. firstCancel ends
	// its context and is called when the link closes.
	first       *warp.MasqueSession
	firstCancel context.CancelFunc
	// WireGuard: the race probe's source port (reused for the first
	// attempt) and round trip (bounds how long that attempt may take).
	wgPort uint16
	wgRTT  time.Duration
}

// up starts strategy s towards ep on dev. dev is owned by the link (pass a
// SharedDevice handle to keep the real device across links).
func (e *Engine) up(ctx context.Context, s *strategy.Strategy, ep netip.AddrPort, dev tun.Device, o upOptions) (*link, error) {
	if o.timeout == 0 {
		o.timeout = 12 * time.Second
	}
	l := &link{strategy: s, endpoint: ep, started: time.Now(), cancel: o.firstCancel}
	if o.first != nil && (s.Raw != "" || s.Transport == warp.WireGuard) {
		o.first.Close() // not usable here
		o.first = nil
	}
	udp, tcp := s.UDP, s.TCP
	if s.Raw != "" {
		if !e.caps.RawEngine {
			_ = dev.Close()
			return nil, errors.New("strategy needs the root engine")
		}
		eng, err := rawengine.Start(ctx, rawengine.Config{Bin: e.caps.RawEngineBin, Logf: e.cfg.Logf},
			rawengine.Target{Addr: ep, UDP: s.Transport.UDP()}, s.ZapretArgs())
		if err != nil {
			_ = dev.Close()
			return nil, err
		}
		l.raw = eng
		udp, tcp = nil, nil // the engine does the desync
	}
	onDecoys := func(st desync.UDPStats) { e.cfg.Logf("%s: %d decoy packets", s.ID, st.Packets) }
	acct := e.Account()
	switch s.Transport {
	case warp.WireGuard:
		// Each attempt uses a fresh UDP socket (new source port, decoys sent
		// again): a DPI or the edge may drop a whole flow, in which case
		// WireGuard's own retransmissions on the same socket never succeed.
		shared := tunnel.NewShared(dev)
		deadline := time.Now().Add(o.timeout)
		per := max(3*time.Second, o.timeout/3)
		target := ep
		for attempt := 0; ; attempt++ {
			cfg := tunnel.WireGuardConfig{
				Profile: acct.WireGuard, Endpoint: target, Device: shared.Handle(), Dialer: e.cfg.Dialer,
				Decoys: udp, Logf: e.cfg.Logf, OnDecoys: onDecoys,
			}
			wait := per
			if attempt == 0 && o.wgPort != 0 {
				// The probe's flow is known to work: reuse it, and do not
				// wait long if the edge changed its mind.
				cfg.LocalPort = o.wgPort
				wait = min(per, max(2*time.Second, 4*o.wgRTT+time.Second))
			}
			wg, err := tunnel.StartWireGuard(cfg)
			if err != nil {
				l.close()
				_ = shared.Close()
				return nil, err
			}
			wait = min(wait, time.Until(deadline))
			hctx, cancel := context.WithTimeout(ctx, wait)
			err = wg.WaitHandshake(hctx)
			cancel()
			if err == nil {
				l.wg, l.shared, l.endpoint = wg, shared, target
				break
			}
			wg.Close()
			if time.Until(deadline) < time.Second || ctx.Err() != nil {
				l.close()
				_ = shared.Close()
				return nil, err
			}
			e.cfg.Logf("%s: no handshake from %s (attempt %d), retrying with a new socket", s.ID, target, attempt+1)
			if l.raw == nil && attempt%2 == 1 {
				target = e.nextEndpoint(warp.WireGuard)
			}
		}
	default:
		attempt := 0
		first := o.first
		dial := func(ctx context.Context) (*warp.MasqueSession, error) {
			if first != nil {
				m := first
				first = nil
				attempt++
				return m, nil
			}
			target := ep
			if attempt > 0 && attempt%2 == 0 && l.raw == nil {
				target = e.nextEndpoint(s.Transport) // rotate on repeated reconnects
			}
			attempt++
			return warp.DialMasque(ctx, warp.MasqueDialConfig{
				Profile: acct.Masque, Endpoint: target, HTTP2: s.Transport == warp.MasqueH2,
				Dialer: e.cfg.Dialer, UDP: udp, TCP: tcp, Timeout: o.timeout, OnDecoys: onDecoys,
			})
		}
		m, err := tunnel.StartMasque(ctx, tunnel.MasqueConfig{Dial: dial, Device: dev, Reconnect: o.reconnect, OnState: o.onState, ClampMSS: e.cfg.ClampMSS})
		if err != nil {
			l.close()
			_ = dev.Close()
			if errors.Is(err, warp.ErrAccessDenied) {
				_ = e.ResetAccount(s.Transport)
			}
			return nil, err
		}
		l.masque = m
	}
	return l, nil
}
