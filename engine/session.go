// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/rahyab/rahyab-core/routing"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/tunnel"
	"github.com/rahyab/rahyab-core/warp"
)

// ConnectOptions configures Connect.
type ConnectOptions struct {
	// Strategy id, or "" / "auto" to use the best known strategy and fall
	// back through the remaining candidates.
	Strategy string
	// Transports restricts auto mode / failover (empty = all).
	Transports []string
	// Device is the platform TUN (Android/iOS fd via tunnel.TUNFromFD, wintun
	// on Windows). nil = SOCKS5 mode with an in-process network stack.
	Device tun.Device
	// SOCKS5 frontend (also available in TUN mode if SOCKSAddr is set).
	SOCKSAddr     string // default 127.0.0.1:1080 in SOCKS mode
	SOCKSUser     string
	SOCKSPassword string
	// Verify each link with cdn-cgi/trace (SOCKS mode only; in TUN mode the
	// platform checks after routing is up).
	Verify bool
	// AutoFailover moves to the next candidate when the link is unhealthy
	// (default true when Strategy is auto).
	AutoFailover bool
	Timeout      time.Duration
	// HealthInterval between health checks (default 15s).
	HealthInterval time.Duration
	OnState        func(state, detail string)
	// Rules split traffic in SOCKS mode (e.g. Iranian sites direct). In TUN
	// mode use routing.TUNRoutes when configuring the platform VPN instead.
	Rules *routing.Router
}

// Session is a running connection.
type Session struct {
	e      *Engine
	o      ConnectOptions
	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	cur       *link
	shared    *tunnel.SharedDevice // TUN mode
	tnet      *netstack.Net        // SOCKS mode: current stack
	addrs     []netip.Addr         // TUN mode: fixed interface addresses
	socks     *tunnel.SOCKS5
	socksAddr string
	up        upstream
	tried     map[string]bool
	done      chan struct{}
	err       error
	once      sync.Once
	stateV    atomic.Value
}

// upstream lets the SOCKS server survive netstack replacement.
type upstream struct{ p atomic.Pointer[netstack.Net] }

func (u *upstream) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	n := u.p.Load()
	if n == nil {
		return nil, errors.New("tunnel is switching")
	}
	return n.DialContext(ctx, network, address)
}

// Connect brings a connection up and keeps it healthy until Close.
func (e *Engine) Connect(ctx context.Context, o ConnectOptions) (*Session, error) {
	auto := o.Strategy == "" || o.Strategy == "auto"
	if auto {
		o.AutoFailover = true
	}
	if o.Device == nil && o.SOCKSAddr == "" {
		o.SOCKSAddr = "127.0.0.1:1080"
	}
	if o.HealthInterval == 0 {
		o.HealthInterval = 15 * time.Second
	}
	if o.OnState == nil {
		o.OnState = func(string, string) {}
	}
	var cands []*strategy.Strategy
	if auto {
		cands = e.candidates(strategy.Filter{Transports: o.Transports})
	} else {
		s := e.byID(o.Strategy)
		if s == nil {
			return nil, fmt.Errorf("engine: unknown strategy %q", o.Strategy)
		}
		if ok, why := s.Supported(e.caps); !ok {
			return nil, fmt.Errorf("engine: strategy %s not runnable here: %s", s.ID, why)
		}
		cands = []*strategy.Strategy{s}
		if o.AutoFailover {
			for _, c := range e.candidates(strategy.Filter{Transports: o.Transports}) {
				if c.ID != s.ID {
					cands = append(cands, c)
				}
			}
		}
	}
	sctx, cancel := context.WithCancel(context.Background())
	ss := &Session{e: e, o: o, ctx: sctx, cancel: cancel, tried: map[string]bool{}, done: make(chan struct{})}
	if o.Device != nil {
		ss.shared = tunnel.NewShared(o.Device)
	}
	stop := context.AfterFunc(ctx, cancel) // caller cancel aborts the first connect
	err := ss.connectFirst(ctx, cands)
	stop()
	if err != nil {
		ss.Close()
		return nil, err
	}
	if o.SOCKSAddr != "" {
		var up tunnel.Upstream = &ss.up
		if o.Rules != nil {
			up = &routing.Dialer{Router: o.Rules, Proxy: &ss.up, Direct: e.cfg.Dialer, Resolver: e.cfg.Dialer.Resolver()}
		}
		ss.socks = &tunnel.SOCKS5{Up: up, Addr: o.SOCKSAddr, User: o.SOCKSUser, Password: o.SOCKSPassword, Logf: e.cfg.Logf}
		if o.Device != nil {
			// TUN mode: SOCKS through the tunnel needs its own stack; the
			// platform normally routes apps via the TUN instead.
			ss.socks = nil
		} else if a, err := ss.socks.Start(); err != nil {
			ss.Close()
			return nil, err
		} else {
			ss.socksAddr = a
		}
	}
	go ss.monitor()
	return ss, nil
}

func (ss *Session) setState(state, detail string) {
	ss.stateV.Store(state + " " + detail)
	ss.o.OnState(state, detail)
}

// connectFirst brings up the first working candidate. A strategy the user
// pinned is tried on its own first; the rest (or all, in auto mode) race.
func (ss *Session) connectFirst(ctx context.Context, cands []*strategy.Strategy) error {
	if len(cands) == 0 {
		return errors.New("engine: no runnable strategy")
	}
	var errs []error
	pinned := ss.o.Strategy != "" && ss.o.Strategy != "auto"
	if pinned || !ss.o.AutoFailover {
		err := ss.bring(ctx, cands[0], nil)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", cands[0].ID, err))
		if !ss.o.AutoFailover {
			return fmt.Errorf("engine: %w", errors.Join(errs...))
		}
		cands = cands[1:]
	}
	if err := ss.connectAny(ctx, cands); err != nil {
		errs = append(errs, err)
		return fmt.Errorf("engine: no strategy connected: %w", errors.Join(errs...))
	}
	return nil
}

// connectAny races the raceable candidates, then tries root-engine
// strategies one by one.
func (ss *Session) connectAny(ctx context.Context, cands []*strategy.Strategy) error {
	e := ss.e
	var errs []error
	// Register each needed transport once, before racing.
	failed := map[warp.Transport]bool{}
	for _, s := range cands {
		if _, done := failed[s.Transport]; done {
			continue
		}
		err := e.EnsureAccount(ctx, s.Transport)
		failed[s.Transport] = err != nil
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Transport, err))
			if ctx.Err() != nil {
				return errors.Join(errs...)
			}
		}
	}
	var racers, serial []*strategy.Strategy
	for _, s := range cands {
		switch {
		case failed[s.Transport]:
		case raceable(s):
			racers = append(racers, s)
		default:
			serial = append(serial, s)
		}
	}
	racers = diversify(racers)
	timeout := ss.timeout()
	for len(racers) > 0 {
		p, rerrs := ss.race(ctx, racers, timeout)
		errs = append(errs, rerrs...)
		if p == nil {
			break
		}
		err := ss.bring(ctx, p.s, p)
		if err == nil {
			return nil
		}
		// Handshake worked but the link did not (e.g. trace check): drop
		// the winner and race the rest again.
		errs = append(errs, fmt.Errorf("%s: %w", p.s.ID, err))
		racers = slices.DeleteFunc(racers, func(s *strategy.Strategy) bool { return s == p.s })
		if ctx.Err() != nil {
			return errors.Join(errs...)
		}
	}
	for _, s := range serial {
		if ctx.Err() != nil {
			break
		}
		err := ss.bring(ctx, s, nil)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", s.ID, err))
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("no candidates"))
	}
	return errors.Join(errs...)
}

func (ss *Session) timeout() time.Duration {
	if ss.o.Timeout > 0 {
		return ss.o.Timeout
	}
	return 15 * time.Second
}

// bring starts strategy s (using the handshake already done by the race
// when pre is set) and replaces the current link on success.
func (ss *Session) bring(ctx context.Context, s *strategy.Strategy, pre *prepared) error {
	e := ss.e
	ss.tried[s.ID] = true
	ss.setState("connecting", s.ID)
	fail := func(err error) error {
		if pre != nil {
			pre.discard()
		}
		return err
	}
	if err := e.EnsureAccount(ctx, s.Transport); err != nil {
		return fail(err)
	}
	addrs, err := e.addrsFor(s.Transport)
	if err != nil {
		return fail(err)
	}
	ep := e.endpointFor(s)
	opts := upOptions{
		reconnect: true, timeout: ss.timeout(),
		onState: func(st tunnel.State, detail string, err error) {
			if st == tunnel.StateReconnecting {
				ss.setState("reconnecting", fmt.Sprintf("%s %v", s.ID, err))
			}
		},
	}
	if pre != nil {
		ep, opts.first, opts.firstCancel = pre.endpoint, pre.masque, pre.cancel
		opts.wgPort, opts.wgRTT = pre.wgPort, pre.wgRTT
	}
	var dev tun.Device
	var tnet *netstack.Net
	if ss.shared != nil {
		if ss.addrs == nil {
			ss.addrs = addrs
		} else if !slices.Equal(ss.addrs, addrs) {
			return fail(errors.New("interface addresses differ from the configured TUN (needs VPN restart)"))
		}
		dev = ss.shared.Handle()
	} else {
		dev, tnet, err = tunnel.NewNetstack(addrs, tunnel.DefaultDNS, 1280)
		if err != nil {
			return fail(err)
		}
	}
	actx, cancel := context.WithTimeout(ctx, ss.timeout())
	defer cancel()
	l, err := e.up(ss.ctx, s, ep, dev, opts) // up owns pre's session from here on
	if err != nil {
		e.store.Failure(e.network(), s.ID, err)
		return err
	}
	if tnet != nil && ss.o.Verify {
		if _, err := checkTrace(actx, tnet); err != nil {
			l.close()
			e.store.Failure(e.network(), s.ID, err)
			return err
		}
	}
	e.store.Success(e.network(), s.ID, l.endpoint.String(), time.Since(l.started), false)
	ss.mu.Lock()
	old := ss.cur
	ss.cur = l
	if tnet != nil {
		ss.tnet = tnet
		ss.up.p.Store(tnet)
	}
	ss.mu.Unlock()
	if old != nil {
		old.close()
	}
	ss.setState("connected", s.ID+" "+l.endpoint.String())
	e.emit(Event{Type: "connected", Strategy: s.ID, Endpoint: l.endpoint.String()})
	return nil
}

func (ss *Session) monitor() {
	t := time.NewTicker(ss.o.HealthInterval)
	defer t.Stop()
	var deviceDone <-chan struct{}
	if ss.shared != nil {
		deviceDone = ss.shared.Done()
	}
	for {
		select {
		case <-ss.ctx.Done():
			return
		case <-deviceDone:
			ss.finish(errors.New("TUN device closed"))
			return
		case <-t.C:
		}
		ss.mu.Lock()
		l := ss.cur
		ss.mu.Unlock()
		if l == nil {
			continue // Close may have cleared the link while the ticker fired.
		}
		err := l.healthy()
		if err == nil {
			continue
		}
		ss.e.emit(Event{Type: "unhealthy", Strategy: l.strategy.ID, Message: err.Error()})
		ss.e.store.Failure(ss.e.network(), l.strategy.ID, err)
		if !ss.o.AutoFailover {
			ss.finish(err)
			return
		}
		if !ss.failover(l.strategy.ID) {
			ss.finish(fmt.Errorf("all strategies failed, last: %w", err))
			return
		}
	}
}

// failover moves to another candidate: untried ones first, then the ones
// tried before, then the failing one again.
func (ss *Session) failover(failing string) bool {
	cands := ss.e.candidates(strategy.Filter{Transports: ss.o.Transports})
	var order []*strategy.Strategy
	for _, s := range cands {
		if !ss.tried[s.ID] && s.ID != failing {
			order = append(order, s)
		}
	}
	for _, s := range cands {
		if ss.tried[s.ID] && s.ID != failing {
			order = append(order, s)
		}
	}
	if s := ss.e.byID(failing); s != nil {
		order = append(order, s)
	}
	if ss.ctx.Err() != nil {
		return false
	}
	return ss.connectAny(ss.ctx, order) == nil
}

func (ss *Session) finish(err error) {
	ss.once.Do(func() {
		ss.mu.Lock()
		ss.err = err
		l := ss.cur
		ss.cur = nil
		ss.mu.Unlock()
		ss.cancel()
		if ss.socks != nil {
			_ = ss.socks.Close()
		}
		if l != nil {
			l.close()
		}
		if ss.shared != nil {
			_ = ss.shared.Close()
		}
		ss.up.p.Store(nil)
		close(ss.done)
		ss.setState("stopped", errString(err))
	})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Close stops the session.
func (ss *Session) Close() { ss.finish(nil) }

// Done is closed when the session ends.
func (ss *Session) Done() <-chan struct{} { return ss.done }

// Err returns why the session ended (nil after Close).
func (ss *Session) Err() error {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	return ss.err
}

// SOCKSAddr returns the SOCKS5 listen address ("" in TUN mode).
func (ss *Session) SOCKSAddr() string {
	return ss.socksAddr
}

// Dialer returns a dialer through the tunnel (SOCKS mode), e.g. for
// UpdateCatalog when the mirrors are blocked; nil in TUN mode.
func (ss *Session) Dialer() routing.ContextDialer {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.tnet == nil {
		return nil
	}
	return &ss.up
}

// Status is a snapshot for UI.
type Status struct {
	State     string `json:"state"`
	Strategy  string `json:"strategy,omitempty"`
	Transport string `json:"transport,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
	Since     int64  `json:"since,omitempty"`
	RX        uint64 `json:"rx"`
	TX        uint64 `json:"tx"`
}

// Status returns the current status.
func (ss *Session) Status() Status {
	st := Status{State: "stopped"}
	if v, ok := ss.stateV.Load().(string); ok {
		st.State, _, _ = cut(v)
	}
	ss.mu.Lock()
	l := ss.cur
	ss.mu.Unlock()
	if l != nil {
		st.Strategy, st.Transport, st.Endpoint = l.strategy.ID, string(l.strategy.Transport), l.endpoint.String()
		st.Since = l.started.Unix()
		switch {
		case l.masque != nil:
			st.RX, st.TX = l.masque.Stats()
		case l.wg != nil:
			st.RX, st.TX = l.wg.Stats()
		}
	}
	return st
}

func cut(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

// Verify checks through the tunnel that traffic exits via WARP (SOCKS mode).
func (ss *Session) Verify(ctx context.Context) (string, error) {
	ss.mu.Lock()
	tnet := ss.tnet
	ss.mu.Unlock()
	if tnet == nil {
		return "", errors.New("verify is available in SOCKS mode; in TUN mode fetch the trace URL through the VPN")
	}
	tr, err := checkTrace(ctx, tnet)
	return tr.Warp, err
}
