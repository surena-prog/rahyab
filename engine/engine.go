// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package engine is the high level API of the core: account management,
// strategy scanning (in-process, no OS VPN needed), connecting in SOCKS5 or
// TUN mode with automatic fallback, health monitoring and per-network
// learning of which strategy works.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rahyab/rahyab-core/caps"
	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/dnsx"
	"github.com/rahyab/rahyab-core/netx"
	"github.com/rahyab/rahyab-core/probe"
	"github.com/rahyab/rahyab-core/routing"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/update"
	"github.com/rahyab/rahyab-core/warp"
)

// Config configures an Engine.
type Config struct {
	DataDir    string                 // account.json and results.json live here
	Dialer     *netx.Dialer           // socket protection / interface binding
	Caps       *strategy.Capabilities // nil = detect
	ZapretDir  string                 // root engine location (optional)
	NoRaw      bool                   // never use the root engine
	Custom     string                 // custom strategies (text format)
	NetworkID  string                 // e.g. "wifi:Home", "cell:43211"; results are kept per network
	DeviceName string
	// Endpoints overrides the endpoint candidates per transport.
	Endpoints map[warp.Transport][]netip.AddrPort
	// API overrides the WARP API options (Dialer and TCP are filled in).
	API warp.APIOptions
	// UpdateKeys are the base64 Ed25519 public keys trusted for catalog
	// bundles; UpdateURLs the mirrors to fetch them from.
	UpdateKeys []string
	// ClampMSS for MASQUE HTTP/3: 0 = 1160 (default), -1 = off.
	ClampMSS   int
	UpdateURLs []string
	// DNS resolves the API and catalog mirror names (system resolver and
	// DNS-over-HTTPS in parallel, poisoned answers refused). nil = default.
	DNS     *dnsx.Resolver
	Logf    func(format string, args ...any)
	OnEvent func(Event)
}

// Event is emitted for UI / logs.
type Event struct {
	Type     string    `json:"type"` // test_start, test_ok, test_fail, connected, state, unhealthy, register
	Strategy string    `json:"strategy,omitempty"`
	Endpoint string    `json:"endpoint,omitempty"`
	Message  string    `json:"message,omitempty"`
	Time     time.Time `json:"time"`
}

// Engine is safe for concurrent use.
type Engine struct {
	cfg      Config
	caps     strategy.Capabilities
	all      []*strategy.Strategy
	store    *probe.Store
	acctPath string

	mu     sync.Mutex
	acct   *warp.Account
	rot    map[warp.Transport]*warp.Rotator
	bundle *update.Bundle
	ver    *update.Verifier
}

// New creates an engine and loads its state.
func New(cfg Config) (*Engine, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("engine: DataDir is required")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	if cfg.Dialer == nil {
		cfg.Dialer = &netx.Dialer{}
	}
	if cfg.NetworkID == "" {
		cfg.NetworkID = "default"
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.OnEvent == nil {
		cfg.OnEvent = func(Event) {}
	}
	if cfg.DNS == nil {
		cfg.DNS = &dnsx.Resolver{Dialer: cfg.Dialer, Logf: cfg.Logf}
	}
	e := &Engine{cfg: cfg, acctPath: filepath.Join(cfg.DataDir, "account.json"), rot: map[warp.Transport]*warp.Rotator{}}
	if cfg.Caps != nil {
		e.caps = *cfg.Caps
	} else {
		e.caps = caps.Detect(caps.Options{ZapretDir: cfg.ZapretDir, NoRaw: cfg.NoRaw})
	}
	var err error
	if len(cfg.UpdateKeys) > 0 {
		if e.ver, err = update.NewVerifier(cfg.UpdateKeys...); err != nil {
			return nil, err
		}
		e.bundle = update.Store{Path: e.bundlePath()}.Load(e.ver)
	}
	e.reloadCatalog()
	if e.store, err = probe.OpenStore(filepath.Join(cfg.DataDir, "results.json")); err != nil {
		return nil, err
	}
	if e.acct, err = warp.LoadAccount(e.acctPath); err != nil {
		return nil, err
	}
	e.resetRotators()
	return e, nil
}

func (e *Engine) bundlePath() string { return filepath.Join(e.cfg.DataDir, "bundle.json") }

// reloadCatalog rebuilds the strategy list (built-in or bundle + custom).
func (e *Engine) reloadCatalog() {
	cat := ""
	if e.bundle != nil {
		cat = e.bundle.Strategies
	}
	all := strategy.LoadCatalog(cat, e.cfg.Custom, func(line int, err error) { e.cfg.Logf("custom strategies line %d: %v", line, err) })
	e.mu.Lock()
	e.all = all
	e.mu.Unlock()
}

// resetRotators: config endpoints > bundle endpoints > defaults.
func (e *Engine) resetRotators() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, t := range []warp.Transport{warp.MasqueH3, warp.MasqueH2, warp.WireGuard} {
		eps := e.cfg.Endpoints[t]
		if len(eps) == 0 && e.bundle != nil {
			for _, f := range strings.Split(e.bundle.Endpoints[string(t)], ",") {
				if ap, err := netip.ParseAddrPort(strings.TrimSpace(f)); err == nil {
					eps = append(eps, ap)
				}
			}
		}
		if len(eps) == 0 {
			eps = warp.DefaultEndpoints(t)
		}
		e.rot[t] = warp.NewRotator(eps)
	}
}

func (e *Engine) strategies() []*strategy.Strategy {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.all
}

// CatalogVersion returns the installed bundle version (0 = built-in).
func (e *Engine) CatalogVersion() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.bundle == nil {
		return 0
	}
	return e.bundle.Version
}

// Rules returns the routing rules: from the bundle if it has some, else
// the built-in Iran rules.
func (e *Engine) Rules() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.bundle != nil && e.bundle.Rules != "" {
		return e.bundle.Rules
	}
	return routing.DefaultRulesIR
}

// ImportCatalog installs a signed bundle (e.g. received as a file).
func (e *Engine) ImportCatalog(data []byte) (*update.Bundle, error) {
	if e.ver == nil {
		return nil, errors.New("engine: no update keys configured")
	}
	b, err := e.ver.Verify(data, e.CatalogVersion())
	if err != nil {
		return nil, err
	}
	return b, e.install(b, data)
}

func (e *Engine) install(b *update.Bundle, data []byte) error {
	if err := (update.Store{Path: e.bundlePath()}).Save(data); err != nil {
		return err
	}
	e.mu.Lock()
	e.bundle = b
	e.mu.Unlock()
	e.reloadCatalog()
	e.resetRotators()
	e.emit(Event{Type: "catalog", Message: fmt.Sprintf("version %d", b.Version)})
	return nil
}

// UpdateCatalog fetches the newest bundle from the mirrors. via is the
// dialer to use (the session's tunnel when connected — mirrors are often
// blocked); nil means direct protected sockets. Returns update.ErrOld when
// already up to date.
func (e *Engine) UpdateCatalog(ctx context.Context, via routing.ContextDialer) (*update.Bundle, error) {
	if e.ver == nil || len(e.cfg.UpdateURLs) == 0 {
		return nil, errors.New("engine: updates not configured")
	}
	if via == nil {
		via = e.cfg.DNS // direct, with DoH: mirrors are often DNS-poisoned
	}
	tr := &http.Transport{DialContext: via.DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 15 * time.Second}
	defer tr.CloseIdleConnections()
	b, data, err := e.ver.Fetch(ctx, &http.Client{Transport: tr, Timeout: 30 * time.Second}, e.cfg.UpdateURLs, e.CatalogVersion())
	if err != nil {
		return nil, err
	}
	return b, e.install(b, data)
}

func (e *Engine) emit(ev Event) {
	ev.Time = time.Now()
	e.cfg.OnEvent(ev)
}

// Caps returns the detected device capabilities.
func (e *Engine) Caps() strategy.Capabilities { return e.caps }

// Strategies returns runnable strategies and the reasons others are skipped.
func (e *Engine) Strategies() ([]*strategy.Strategy, map[string]string) {
	return strategy.Select(e.strategies(), strategy.Filter{Caps: e.caps})
}

// Store exposes the results store.
func (e *Engine) Store() *probe.Store { return e.store }

// NetworkID returns the current network id.
func (e *Engine) NetworkID() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.NetworkID
}

// SetNetworkID switches the network whose results are used (call it when
// the device changes Wi-Fi / SIM).
func (e *Engine) SetNetworkID(id string) {
	e.mu.Lock()
	changed := e.cfg.NetworkID != id
	e.cfg.NetworkID = id
	e.mu.Unlock()
	if changed {
		e.cfg.DNS.CloseIdle() // answers and connections belong to the old network
	}
}

func (e *Engine) network() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.NetworkID
}

func (e *Engine) byID(id string) *strategy.Strategy {
	for _, s := range e.strategies() {
		if s.ID == id {
			return s
		}
	}
	return nil
}

// Account returns the current account (read-only use).
func (e *Engine) Account() *warp.Account {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.acct
}

func (e *Engine) saveAccount() error { return e.acct.Save(e.acctPath) }

func (e *Engine) hasProfile(t warp.Transport) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t == warp.WireGuard {
		return e.acct.WireGuard != nil && e.acct.WireGuard.PeerPublicKey != ""
	}
	return e.acct.Masque != nil && e.acct.Masque.Enrolled
}

// EnsureAccount registers the device needed by transport t. The user must
// have accepted the Cloudflare WARP terms before this is called.
//
// If the API is unreachable directly, the TLS desync plans of the runnable
// HTTP/2 strategies are tried for the API connection too (registration and
// tunnel are independent: a plan that unblocks the API need not unblock
// the tunnel, and vice versa).
func (e *Engine) EnsureAccount(ctx context.Context, t warp.Transport) error {
	if e.hasProfile(t) {
		return nil
	}
	plans := []*strategy.Strategy{nil} // direct first
	if known := e.store.Best("api:" + e.network()); len(known) > 0 {
		if s := e.byID(known[0]); s != nil {
			plans = []*strategy.Strategy{s, nil}
		}
	}
	runnable, _ := e.Strategies()
	for _, s := range runnable {
		if s.Transport == warp.MasqueH2 && !s.TCP.Empty() && s.Raw == "" {
			plans = append(plans, s)
		}
	}
	var errs []error
	for _, s := range plans {
		o := e.apiOptions()
		name := "direct"
		if s != nil {
			o.TCP = s.TCP
			name = s.ID
		}
		api := warp.NewAPI(o)
		e.emit(Event{Type: "register", Strategy: name, Message: string(t)})
		e.mu.Lock()
		var err error
		save := e.saveAccount
		if t == warp.WireGuard {
			err = e.acct.EnsureWireGuard(ctx, api, save)
		} else {
			err = e.acct.EnsureMasque(ctx, api, e.cfg.DeviceName, save)
		}
		e.mu.Unlock()
		if err == nil {
			if s != nil {
				e.store.Success("api:"+e.network(), s.ID, "", 0, true)
			}
			return nil
		}
		var apiErr *warp.APIError
		if errors.As(err, &apiErr) {
			return err // the API answered: not a blocking problem
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		errs = append(errs, fmt.Errorf("%s: %w", name, err))
		e.cfg.Logf("registration via %s failed: %v", name, err)
	}
	return fmt.Errorf("engine: registration failed: %w", errors.Join(errs...))
}

// SetLicense applies a WARP+ license key to every registered device. The key
// is not stored.
func (e *Engine) SetLicense(ctx context.Context, key string) error {
	api := warp.NewAPI(e.apiOptions())
	acct := e.Account()
	var errs []error
	if m := acct.Masque; m != nil && m.DeviceID != "" {
		errs = append(errs, api.SetLicense(ctx, m.DeviceID, m.Token, key))
	}
	if w := acct.WireGuard; w != nil && w.DeviceID != "" {
		errs = append(errs, api.SetLicense(ctx, w.DeviceID, w.Token, key))
	}
	return errors.Join(errs...)
}

// ResetAccount forgets the local registration (e.g. after ErrAccessDenied).
func (e *Engine) ResetAccount(t warp.Transport) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t == warp.WireGuard {
		e.acct.WireGuard = nil
	} else {
		e.acct.Masque = nil
	}
	return e.saveAccount()
}

// ScanEndpoints probes WireGuard endpoints with a handshake (optionally with
// the decoys of strategy decoyID) and returns the reachable ones by RTT.
// Requests are bounded to avoid accidental resource exhaustion from callers.
func (e *Engine) ScanEndpoints(ctx context.Context, n, concurrency int, decoyID string) ([]warp.ProbeResult, error) {
	const maxEndpoints, maxConcurrency = 10_000, 256
	if n < 1 || n > maxEndpoints {
		return nil, fmt.Errorf("engine: endpoint count must be between 1 and %d", maxEndpoints)
	}
	if concurrency <= 0 {
		concurrency = 32
	}
	if concurrency > maxConcurrency {
		return nil, fmt.Errorf("engine: endpoint concurrency must not exceed %d", maxConcurrency)
	}
	if err := e.EnsureAccount(ctx, warp.WireGuard); err != nil {
		return nil, err
	}
	var decoys *desync.UDPPlan
	if s := e.byID(decoyID); s != nil {
		decoys = s.UDP
	}
	prof := e.Account().WireGuard
	eps := warp.RandomWireGuardEndpoints(n)
	results := make([]warp.ProbeResult, len(eps))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, ep := range eps {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, ep netip.AddrPort) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = warp.ProbeWireGuard(ctx, e.cfg.Dialer, prof, ep, decoys, 2*time.Second)
		}(i, ep)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var ok []warp.ProbeResult
	for _, r := range results {
		if r.Err == nil {
			ok = append(ok, r)
		}
	}
	sortByRTT(ok)
	if len(ok) > 0 {
		var list []netip.AddrPort
		for _, r := range ok {
			list = append(list, r.Endpoint)
		}
		e.mu.Lock()
		e.rot[warp.WireGuard] = warp.NewRotator(list)
		e.mu.Unlock()
	}
	return ok, nil
}

func sortByRTT(r []warp.ProbeResult) {
	for i := 1; i < len(r); i++ {
		for j := i; j > 0 && r[j].RTT < r[j-1].RTT; j-- {
			r[j], r[j-1] = r[j-1], r[j]
		}
	}
}

func (e *Engine) nextEndpoint(t warp.Transport) netip.AddrPort {
	e.mu.Lock()
	r := e.rot[t]
	e.mu.Unlock()
	return r.Next()
}

// endpointFor prefers the endpoint that last worked for this strategy.
func (e *Engine) endpointFor(s *strategy.Strategy) netip.AddrPort {
	if r := e.store.Get(e.network(), s.ID); r != nil && r.Endpoint != "" {
		if ap, err := netip.ParseAddrPort(r.Endpoint); err == nil {
			return ap
		}
	}
	return e.nextEndpoint(s.Transport)
}

// apiOptions are the WARP API options with the engine's dialer and resolver.
func (e *Engine) apiOptions() warp.APIOptions {
	o := e.cfg.API
	o.Dialer = e.cfg.Dialer
	if o.Lookup == nil {
		o.Lookup = e.cfg.DNS.LookupNetIP
	}
	return o
}
