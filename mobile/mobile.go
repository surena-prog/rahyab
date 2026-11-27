// Package mobile is the gomobile-bindable API of the Rahyab core (Android
// .aar, iOS/macOS .xcframework). It only uses types gomobile can export:
// strings (JSON for structured data), ints, bools, errors and interfaces.
//
// Android usage (sketch):
//
//	core = Mobile.newCore(filesDir, "wifi:" + ssid, customText, protector, callback)
//	core.register("all")                 // after the user accepted the WARP ToS
//	val addrs = core.addresses("masque") // JSON array, configure VpnService.Builder
//	val pfd = builder.establish()
//	core.startTUN(pfd.detachFd().toLong(), "auto", "masque-h3,masque-h2")
//
// Every blocking method must be called off the UI thread.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/rahyab/rahyab-core/engine"
	"github.com/rahyab/rahyab-core/netx"
	"github.com/rahyab/rahyab-core/tunnel"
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
	err := c.start(engine.ConnectOptions{SOCKSAddr: addr, Strategy: strategy, Transports: splitCSV(transports), AutoFailover: true, Verify: true})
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
	defer cancel()
	ss, err := c.e.Connect(ctx, o)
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

// Stop disconnects.
func (c *Core) Stop() {
	c.mu.Lock()
	ss := c.ss
	c.ss = nil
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
