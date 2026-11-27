// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package mobile is the gomobile-bindable API of the Rahyab core (Android
// .aar, iOS/macOS .xcframework). It only uses types gomobile can export:
// strings (JSON for structured data), ints, bools, errors and interfaces.
//
// Android usage (sketch):
//
//	core = Mobile.newCore(filesDir, "wifi:" + ssid, customText, protector, callback)
//	core.register("all")                 // after the user accepted the WARP ToS
//	val addrs = core.addresses("masque") // JSON array, configure VpnService.Builder
//	core.setSplit("ir", "")              // optional: Iranian IPs bypass the VPN
//	val routes = core.tunRoutes(600, "", false) // JSON {"v4":[..],"v6":[..]} -> builder.addRoute
//	val pfd = builder.establish()
//	core.startTUN(pfd.detachFd().toLong(), "auto", "masque-h3,masque-h2")
//
// Every blocking method must be called off the UI thread.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/rahyab/rahyab-core/engine"
	"github.com/rahyab/rahyab-core/netx"
	"github.com/rahyab/rahyab-core/routing"
	"github.com/rahyab/rahyab-core/tunnel"
	"github.com/rahyab/rahyab-core/update"
	"github.com/rahyab/rahyab-core/warp"
)

// Version of the core.
const Version = "0.1.0-dev"

// Protector excludes a socket from the VPN (Android VpnService.protect).
// Return false if the socket could not be protected.
type Protector interface {
	Protect(fd int) bool
}

// Callback receives asynchronous notifications. Implementations must return
// quickly (post to a handler / queue).
type Callback interface {
	// OnEvent: JSON {"type","strategy","endpoint","message","time"}.
	OnEvent(eventJSON string)
	// OnState: connecting | connected | reconnecting | stopped.
	OnState(state, detail string)
	// Log: diagnostic line.
	Log(line string)
}

// Core wraps an engine and at most one session.
type Core struct {
	e  *engine.Engine
	cb Callback

	mu         sync.Mutex
	ss         *engine.Session
	scanCancel context.CancelFunc
	connCancel context.CancelFunc // aborts a Connect in progress
	rules      *routing.Router    // split routing; nil = everything via WARP
	splitMode  string
}

// Options for NewCoreWithOptions (JSON).
type Options struct {
	DataDir   string `json:"data_dir"`
	NetworkID string `json:"network_id"`
	Custom    string `json:"custom"`
	ZapretDir string `json:"zapret_dir"`
	NoRaw     bool   `json:"no_raw"`
	Interface string `json:"interface"`
	Device    string `json:"device_name"`
	// UpdateKeys are trusted Ed25519 public keys (base64) for signed
	// catalog bundles; UpdateURLs the mirrors.
	UpdateKeys []string `json:"update_keys"`
	UpdateURLs []string `json:"update_urls"`
	// ClampMSS for MASQUE HTTP/3: 0 = 1160, -1 = off.
	ClampMSS int `json:"clamp_mss"`
	// Split: "" / "none", "ir" (Iranian sites direct), or "custom" with
	// Rules holding the rule text.
	Split string `json:"split"`
	Rules string `json:"rules"`
}

// NewCore creates a core. protector may be nil on desktop.
func NewCore(dataDir, networkID, customStrategies string, protector Protector, cb Callback) (*Core, error) {
	b, _ := json.Marshal(Options{DataDir: dataDir, NetworkID: networkID, Custom: customStrategies})
	return NewCoreWithOptions(string(b), protector, cb)
}

// NewCoreWithOptions creates a core from JSON Options.
func NewCoreWithOptions(optionsJSON string, protector Protector, cb Callback) (*Core, error) {
	var o Options
	if err := json.Unmarshal([]byte(optionsJSON), &o); err != nil {
		return nil, err
	}
	c := &Core{cb: cb}
	d := &netx.Dialer{Interface: o.Interface}
	if protector != nil {
		d.Protector = netx.ProtectFunc(protector.Protect)
	}
	if o.Device == "" {
		o.Device = "rahyab"
	}
	e, err := engine.New(engine.Config{
		DataDir: o.DataDir, NetworkID: o.NetworkID, Custom: o.Custom, ZapretDir: o.ZapretDir, NoRaw: o.NoRaw,
		Dialer: d, DeviceName: o.Device,
		UpdateKeys: o.UpdateKeys, UpdateURLs: o.UpdateURLs, ClampMSS: o.ClampMSS,
		Logf: c.logf,
		OnEvent: func(ev engine.Event) {
			if cb != nil {
				b, _ := json.Marshal(ev)
				cb.OnEvent(string(b))
			}
		},
	})
	if err != nil {
		return nil, err
	}
	c.e = e
	if err := c.SetSplit(o.Split, o.Rules); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Core) logf(format string, args ...any) {
	if c.cb != nil {
		c.cb.Log(sprintf(format, args...))
	}
}

func toJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

// Version returns the core version.
func (c *Core) Version() string { return Version }

// Caps returns the device capabilities as JSON.
func (c *Core) Caps() string { return toJSON(c.e.Caps()) }

// Strategies returns {"runnable":[...],"skipped":{id:reason}} as JSON.
func (c *Core) Strategies() string {
	r, s := c.e.Strategies()
	return toJSON(map[string]any{"runnable": r, "skipped": s})
}

// SetNetwork switches the network id (call on Wi-Fi/SIM change).
func (c *Core) SetNetwork(id string) { c.e.SetNetworkID(id) }

// Register creates the WARP device(s): "masque", "wireguard" or "all".
// Only call after the user accepted the Cloudflare WARP terms.
func (c *Core) Register(transport string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	list := []warp.Transport{warp.MasqueH3, warp.WireGuard}
	if transport != "all" && transport != "" {
		t, err := warp.ParseTransport(transport)
		if err != nil {
			return err
		}
		list = []warp.Transport{t}
	}
	for _, t := range list {
		if err := c.e.EnsureAccount(ctx, t); err != nil {
			return err
		}
	}
	return nil
}

// SetLicense applies a WARP+ key.
func (c *Core) SetLicense(key string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return c.e.SetLicense(ctx, key)
}

// Account returns a redacted account summary as JSON (no keys / tokens).
func (c *Core) Account() string {
	a := c.e.Account()
	out := map[string]any{}
	if m := a.Masque; m != nil {
		out["masque"] = map[string]any{"device_id": m.DeviceID, "enrolled": m.Enrolled, "ipv4": m.AddrV4, "ipv6": m.AddrV6}
	}
	if w := a.WireGuard; w != nil {
		out["wireguard"] = map[string]any{"device_id": w.DeviceID, "ipv4": w.AddrV4, "ipv6": w.AddrV6}
	}
	return toJSON(out)
}

// Addresses returns the TUN addresses for a transport as a JSON array.
func (c *Core) Addresses(transport string) (string, error) {
	t, err := warp.ParseTransport(transport)
	if err != nil {
		return "", err
	}
	a, err := c.e.Addresses(t)
	if err != nil {
		return "", err
	}
	return toJSON(a), nil
}

// ScanOptionsJSON mirrors engine.ScanOptions.
type scanOptions struct {
	Quick      bool     `json:"quick"`
	Want       int      `json:"want"`
	Transports []string `json:"transports"`
	Tags       []string `json:"tags"`
	IDs        []string `json:"ids"`
	TimeoutMs  int      `json:"timeout_ms"`
	Confirm    bool     `json:"confirm"`
	NoRecord   bool     `json:"no_record"`
}

// Scan tests strategies (blocking) and returns the results as JSON. Each
// result is also delivered as an event of type test_ok / test_fail.
// Do not scan while another VPN is active (pass "no_record":true if you must).
func (c *Core) Scan(optionsJSON string) (string, error) {
	var o scanOptions
	if optionsJSON != "" {
		if err := json.Unmarshal([]byte(optionsJSON), &o); err != nil {
			return "", err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	if c.scanCancel != nil {
		c.mu.Unlock()
		cancel()
		return "", errors.New("a scan is already running")
	}
	c.scanCancel = cancel
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.scanCancel = nil
		c.mu.Unlock()
		cancel()
	}()
	res, err := c.e.Scan(ctx, engine.ScanOptions{
		Quick: o.Quick, Want: o.Want, Transports: o.Transports, Tags: o.Tags, IDs: o.IDs,
		Timeout: time.Duration(o.TimeoutMs) * time.Millisecond, Confirm: o.Confirm, NoRecord: o.NoRecord,
	})
	return toJSON(res), err
}

// CancelScan aborts a running scan.
func (c *Core) CancelScan() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.scanCancel != nil {
		c.scanCancel()
	}
}

// StartTUN connects using a TUN file descriptor the platform configured
// (ownership is transferred; it is closed on Stop). strategy: id or "auto".
// transports: comma separated restriction (must match the TUN addresses).
func (c *Core) StartTUN(fd int, strategy, transports string) error {
	dev, err := tunnel.TUNFromFD(fd, 1280)
	if err != nil {
		return err
	}
	return c.start(engine.ConnectOptions{Device: dev, Strategy: strategy, Transports: splitCSV(transports), AutoFailover: true})
}

// StartSOCKS connects in proxy mode and returns the listen address.
func (c *Core) StartSOCKS(addr, strategy, transports string) (string, error) {
	if addr == "" {
		addr = "127.0.0.1:1080"
	}
	c.mu.Lock()
	rules := c.rules
	c.mu.Unlock()
	err := c.start(engine.ConnectOptions{SOCKSAddr: addr, Strategy: strategy, Transports: splitCSV(transports), AutoFailover: true, Verify: true, Rules: rules})
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ss.SOCKSAddr(), nil
}

func (c *Core) start(o engine.ConnectOptions) error {
	c.mu.Lock()
	if c.ss != nil {
		c.mu.Unlock()
		if o.Device != nil {
			_ = o.Device.Close()
		}
		return errors.New("already connected")
	}
	c.mu.Unlock()
	o.OnState = func(state, detail string) {
		if c.cb != nil {
			c.cb.OnState(state, detail)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	c.mu.Lock()
	c.connCancel = cancel
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.connCancel = nil
		c.mu.Unlock()
		cancel()
	}()
	ss, err := c.e.Connect(ctx, o)
	if err == nil && ctx.Err() != nil { // Stop raced with a successful connect
		ss.Close()
		err = errors.New("cancelled")
	}
	if err != nil {
		if o.Device != nil {
			_ = o.Device.Close()
		}
		return err
	}
	c.mu.Lock()
	c.ss = ss
	c.mu.Unlock()
	go func() {
		<-ss.Done()
		c.mu.Lock()
		if c.ss == ss {
			c.ss = nil
		}
		c.mu.Unlock()
	}()
	return nil
}

// Stop disconnects, also aborting a StartTUN/StartSOCKS still connecting.
func (c *Core) Stop() {
	c.mu.Lock()
	ss := c.ss
	c.ss = nil
	if c.connCancel != nil {
		c.connCancel()
	}
	c.mu.Unlock()
	if ss != nil {
		ss.Close()
	}
}

// Status returns the session status as JSON.
func (c *Core) Status() string {
	c.mu.Lock()
	ss := c.ss
	c.mu.Unlock()
	if ss == nil {
		return toJSON(engine.Status{State: "stopped"})
	}
	return toJSON(ss.Status())
}

// Results returns the remembered strategy results for the current network.
func (c *Core) Results() string {
	st := c.e.Store()
	out := map[string]any{}
	for _, id := range st.Best(c.e.NetworkID()) {
		out[id] = st.Get(c.e.NetworkID(), id)
	}
	return toJSON(map[string]any{"network": c.e.NetworkID(), "order": st.Best(c.e.NetworkID()), "results": out})
}

func splitCSV(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// SetSplit configures split routing. mode: "none" (or ""), "ir" (built-in
// Iran rules, or the ones from the installed catalog bundle), "custom"
// (rulesText). Applies to the next StartSOCKS and to TUNRoutes.
func (c *Core) SetSplit(mode, rulesText string) error {
	var r *routing.Router
	var err error
	switch mode {
	case "", "none":
	case "ir":
		r, err = routing.Parse(c.e.Rules())
	case "custom":
		r, err = routing.Parse(rulesText)
	default:
		err = fmt.Errorf("unknown split mode %q", mode)
	}
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.rules, c.splitMode = r, mode
	c.mu.Unlock()
	return nil
}

// Rules returns the active rule text ("" when split routing is off), e.g.
// to prefill a rules editor.
func (c *Core) Rules() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rules == nil {
		return ""
	}
	return c.rules.Text()
}

// DefaultRules returns the Iran rules the "ir" mode uses.
func (c *Core) DefaultRules() string { return c.e.Rules() }

// Decide tells how a host name or IP would be routed: proxy, direct, block.
func (c *Core) Decide(host string) string {
	c.mu.Lock()
	r := c.rules
	c.mu.Unlock()
	if r == nil {
		return routing.Proxy.String()
	}
	return r.Decide(host).String()
}

// TUNRoutes returns the routes for VpnService.Builder.addRoute as JSON
// {"v4":["0.0.0.0/1",...],"v6":[...],"split":true}. Without split routing it
// is the full default route. maxRoutes ~600 keeps establish() fast;
// excludeCSV adds prefixes to keep outside (normally not needed: core
// sockets are protected).
func (c *Core) TUNRoutes(maxRoutes int, excludeCSV string, noIPv6 bool) (string, error) {
	c.mu.Lock()
	r := c.rules
	c.mu.Unlock()
	type out struct {
		V4    []string `json:"v4"`
		V6    []string `json:"v6"`
		Split bool     `json:"split"`
	}
	o := routing.RouteOptions{MaxRoutes: maxRoutes, NoIPv6: noIPv6}
	for _, x := range splitCSV(excludeCSV) {
		p, err := netip.ParsePrefix(x)
		if err != nil {
			return "", err
		}
		o.Exclude = append(o.Exclude, p)
	}
	if r == nil && len(o.Exclude) == 0 {
		res := out{V4: []string{"0.0.0.0/0"}, V6: []string{"::/0"}}
		if noIPv6 {
			res.V6 = []string{}
		}
		return toJSON(res), nil
	}
	if r == nil {
		r, _ = routing.Parse("default proxy")
	}
	v4, v6 := routing.TUNRoutes(r, o)
	res := out{V4: []string{}, V6: []string{}, Split: true}
	for _, p := range v4 {
		res.V4 = append(res.V4, p.String())
	}
	for _, p := range v6 {
		res.V6 = append(res.V6, p.String())
	}
	return toJSON(res), nil
}

// CatalogVersion is the installed bundle version (0 = built-in catalog).
func (c *Core) CatalogVersion() int64 { return c.e.CatalogVersion() }

func (c *Core) catalogApplied(b *update.Bundle) string {
	c.mu.Lock()
	mode := c.splitMode
	c.mu.Unlock()
	if mode == "ir" { // rules may come from the new bundle
		_ = c.SetSplit("ir", "")
	}
	list, _ := c.e.Strategies()
	return toJSON(map[string]any{"updated": true, "version": b.Version, "notes": b.Notes, "strategies": len(list)})
}

// ImportCatalog installs a signed bundle (file shared offline, QR, ...).
// Returns {"updated":true,"version":N,"notes":"...","strategies":N}.
func (c *Core) ImportCatalog(bundle string) (string, error) {
	b, err := c.e.ImportCatalog([]byte(bundle))
	if err != nil {
		return "", err
	}
	return c.catalogApplied(b), nil
}

// UpdateCatalog fetches the newest bundle from the configured mirrors,
// through the tunnel when a SOCKS session is up. Returns
// {"updated":false,"version":N} when already current.
func (c *Core) UpdateCatalog() (string, error) {
	c.mu.Lock()
	ss := c.ss
	c.mu.Unlock()
	var via routing.ContextDialer
	if ss != nil {
		via = ss.Dialer()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b, err := c.e.UpdateCatalog(ctx, via)
	if errors.Is(err, update.ErrOld) {
		return toJSON(map[string]any{"updated": false, "version": c.e.CatalogVersion()}), nil
	}
	if err != nil {
		return "", err
	}
	return c.catalogApplied(b), nil
}

// Diagnose probes the network (DNS poisoning, TLS resets, QUIC/WireGuard
// reachability) and returns a shareable JSON report without secrets.
// Takes up to ~15 s; call it off the UI thread.
func (c *Core) Diagnose() string {
	return toJSON(c.e.Diagnose(context.Background()))
}

// ResetAccount forgets the WARP device(s): "masque", "wireguard" or "all".
// The next Register creates new ones (stop the session first).
func (c *Core) ResetAccount(transport string) error {
	list := []warp.Transport{warp.MasqueH3, warp.WireGuard}
	if transport != "all" && transport != "" {
		t, err := warp.ParseTransport(transport)
		if err != nil {
			return err
		}
		list = []warp.Transport{t}
	}
	for _, t := range list {
		if err := c.e.ResetAccount(t); err != nil {
			return err
		}
	}
	return nil
}

// ClearResults forgets the scan history of the current network, or of all
// networks when all is true.
func (c *Core) ClearResults(all bool) {
	if all {
		c.e.Store().ForgetAll()
	} else {
		c.e.Store().Forget(c.e.NetworkID())
	}
}
