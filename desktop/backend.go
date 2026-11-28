// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"golang.zx2c4.com/wireguard/tun"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/rahyab/rahyab-core/mobile"

	"github.com/rahyab/rahyab-core/desktop/internal/autostart"
	"github.com/rahyab/rahyab-core/desktop/internal/helperctl"
	"github.com/rahyab/rahyab-core/desktop/internal/httpproxy"
	"github.com/rahyab/rahyab-core/desktop/internal/netid"
	"github.com/rahyab/rahyab-core/desktop/internal/rivals"
	"github.com/rahyab/rahyab-core/desktop/internal/sysproxy"
	"github.com/rahyab/rahyab-core/desktop/internal/tunproto"
)

// Build-time settings (-ldflags "-X main.Version=... -X main.UpdateKeys=...").
var (
	Version    = "dev"
	UpdateKeys = "" // comma-separated Ed25519 public keys for catalog bundles
	UpdateURLs = "" // comma-separated catalog mirrors
	SourceURL  = "" // corresponding source (GPL); set by CI to the repository URL
)

// Settings are the user's choices, stored in DataDir/desktop.json.
type Settings struct {
	Mode           string `json:"mode"`     // proxy | tun
	Protocol       string `json:"protocol"` // auto | h3 | h2 | wg
	Strategy       string `json:"strategy"` // "" = automatic
	Split          string `json:"split"`    // none | ir | custom
	CustomRules    string `json:"customRules"`
	IPv6           bool   `json:"ipv6"`
	SystemProxy    bool   `json:"systemProxy"` // proxy mode: set the Windows proxy
	SOCKSPort      int    `json:"socksPort"`
	Theme          string `json:"theme"` // system | light | dark
	Lang           string `json:"lang"`  // fa | en
	ConnectOnStart bool   `json:"connectOnStart"`
	Autostart      bool   `json:"autostart"`
	// TOSAccepted: the user accepted the Cloudflare WARP terms (onboarding);
	// nothing is registered with Cloudflare before that.
	TOSAccepted bool `json:"tosAccepted"`
}

func defaultSettings() Settings {
	return Settings{
		Mode: "proxy", Protocol: "auto", Split: "ir", SystemProxy: true,
		SOCKSPort: 10808, Theme: "system", Lang: "fa",
	}
}

func (s *Settings) normalize() {
	d := defaultSettings()
	pick := func(v *string, ok []string, def string) {
		for _, o := range ok {
			if *v == o {
				return
			}
		}
		*v = def
	}
	pick(&s.Mode, []string{"proxy", "tun"}, d.Mode)
	pick(&s.Protocol, []string{"auto", "h3", "h2", "wg"}, d.Protocol)
	pick(&s.Split, []string{"none", "ir", "custom"}, d.Split)
	pick(&s.Theme, []string{"system", "light", "dark"}, d.Theme)
	pick(&s.Lang, []string{"fa", "en"}, d.Lang)
	if s.SOCKSPort < 1024 || s.SOCKSPort > 65535 {
		s.SOCKSPort = d.SOCKSPort
	}
}

// transports maps the protocol choice to the core's transport list and the
// account family (MASQUE and WireGuard registrations differ).
func (s Settings) transports() (list, family string) {
	switch s.Protocol {
	case "h3":
		return "masque-h3", "masque"
	case "h2":
		return "masque-h2", "masque"
	case "wg":
		return "wireguard", "wireguard"
	}
	return "masque-h3,masque-h2", "masque"
}

// State is pushed to the UI on every change ("rahyab:state").
type State struct {
	State     string `json:"state"` // stopped | connecting | connected | reconnecting | stopping
	Phase     string `json:"phase,omitempty"`
	Mode      string `json:"mode"`
	Strategy  string `json:"strategy,omitempty"`
	Transport string `json:"transport,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
	Since     int64  `json:"since,omitempty"` // unix ms
	Rx        int64  `json:"rx"`
	Tx        int64  `json:"tx"`
	SOCKS     string `json:"socks,omitempty"`
	HTTP      string `json:"http,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Info is static-ish data for the UI.
type Info struct {
	Version         string `json:"version"`
	CoreVersion     string `json:"coreVersion"`
	CatalogVersion  int64  `json:"catalogVersion"`
	DataDir         string `json:"dataDir"`
	OS              string `json:"os"` // runtime.GOOS
	TUNSupported    bool   `json:"tunSupported"`
	HelperInstalled bool   `json:"helperInstalled"`
	ProxySupported  bool   `json:"proxySupported"`
	Network         string `json:"network"`
	Caps            string `json:"caps"`
	SourceURL       string `json:"sourceUrl"`
}

// Backend is the Wails service the UI talks to.
type Backend struct {
	dataDir  string
	emit     func(name string, data any)
	openPath func(path string) error // file manager, set by main

	mu       sync.Mutex
	core     *mobile.Core
	coreIf   string // interface the core is bound to ("" = none)
	settings Settings
	state    State
	cancel   context.CancelFunc // in-flight connect
	proxy    *httpproxy.Server
	dev      tun.Device
	sys      *sysproxy.Manager
	network  netid.Network
	monitor  chan struct{}

	logMu   sync.Mutex
	logs    []string
	logFile *os.File // DataDir/rahyab.log, kept across restarts for support
	logSize int64
}

// logFileMax rotates rahyab.log to rahyab.log.1 at this size.
const logFileMax = 1 << 20

func (b *Backend) openLogFile() {
	path := filepath.Join(b.dataDir, "rahyab.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > logFileMax {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	fi, _ := f.Stat()
	b.logFile = f
	if fi != nil {
		b.logSize = fi.Size()
	}
	fmt.Fprintf(f, "---- %s Rahyab %s (core %s) %s/%s\n", time.Now().Format(time.RFC3339), Version, mobile.Version, runtime.GOOS, runtime.GOARCH)
}

// NewBackend loads settings and restores a system proxy left behind by a
// crash. emit may be replaced later (before the UI starts).
func NewBackend(dataDir string) (*Backend, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	b := &Backend{
		dataDir:  dataDir,
		emit:     func(string, any) {},
		settings: defaultSettings(),
		state:    State{State: "stopped"},
		sys:      sysproxy.New(dataDir),
	}
	b.openLogFile()
	if data, err := os.ReadFile(b.settingsPath()); err == nil {
		_ = json.Unmarshal(data, &b.settings)
	}
	b.settings.normalize()
	b.state.Mode = b.settings.Mode
	if b.sys.Pending() {
		if err := b.sys.Restore(); err != nil {
			b.logf("restore system proxy: %v", err)
		} else {
			b.logf("system proxy restored after an unclean exit")
		}
	}
	b.network, _ = netid.Current("Rahyab")
	if err := b.ensureCore(""); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Backend) settingsPath() string { return filepath.Join(b.dataDir, "desktop.json") }

// ---- core callback -------------------------------------------------------

type coreCB struct{ b *Backend }

func (c coreCB) OnEvent(ev string) {
	c.b.emit("rahyab:event", ev)
	var e struct{ Type, Strategy, Endpoint, Message string }
	if json.Unmarshal([]byte(ev), &e) == nil {
		c.b.logf("[%s] %s %s %s", e.Type, e.Strategy, e.Endpoint, e.Message)
	}
}

func (c coreCB) OnState(state, detail string) {
	b := c.b
	b.mu.Lock()
	// The core reports its own lifecycle; "stopped" while we think we are
	// connected means the session died (all strategies failed).
	switch state {
	case "connected", "reconnecting":
		if b.state.State != "stopping" {
			b.state.State = state
			b.state.Error = ""
		}
	case "stopped":
		if b.state.State == "connected" || b.state.State == "reconnecting" {
			b.state.Error = detail
			go b.Disconnect()
		}
	}
	b.mu.Unlock()
	go b.refresh() // never call back into the core from its callback
}

func (c coreCB) Log(line string) { c.b.logf("%s", line) }

// ensureCore (re)creates the core, bound to iface ("" = default routing).
// Binding matters in TUN mode only: the core's own sockets must leave via the
// physical interface, not loop into the Rahyab adapter.
func (b *Backend) ensureCore(iface string) error {
	b.mu.Lock()
	if b.core != nil && b.coreIf == iface {
		b.mu.Unlock()
		return nil
	}
	opts := map[string]any{
		"data_dir":    b.dataDir,
		"network_id":  b.network.ID,
		"device_name": "Rahyab Desktop",
		"interface":   iface,
		"update_keys": splitList(UpdateKeys),
		"update_urls": splitList(UpdateURLs),
		"split":       b.settings.Split,
		"rules":       b.settings.CustomRules,
	}
	b.mu.Unlock()
	raw, _ := json.Marshal(opts)
	core, err := mobile.NewCoreWithOptions(string(raw), nil, coreCB{b})
	if err != nil {
		return err
	}
	b.mu.Lock()
	old := b.core
	b.core, b.coreIf = core, iface
	b.mu.Unlock()
	// Outside the lock: Stop reports "stopped" through the callback.
	if old != nil {
		old.Stop()
	}
	return nil
}

func splitList(s string) []string {
	out := []string{}
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func (b *Backend) c() *mobile.Core {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.core
}

// ---- logging / state ----------------------------------------------------

func (b *Backend) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05 ") + fmt.Sprintf(format, args...)
	b.logMu.Lock()
	b.logs = append(b.logs, line)
	if len(b.logs) > 2000 {
		b.logs = append([]string(nil), b.logs[len(b.logs)-1500:]...)
	}
	if b.logFile != nil {
		n, _ := b.logFile.WriteString(line + "\n")
		if b.logSize += int64(n); b.logSize > logFileMax {
			_ = b.logFile.Close()
			b.logFile = nil
			b.openLogFile()
		}
	}
	b.logMu.Unlock()
	b.emit("rahyab:log", line)
}

// refresh merges the core status into the state and pushes it to the UI.
func (b *Backend) refresh() {
	b.mu.Lock()
	core := b.core
	b.mu.Unlock()
	var st struct {
		State     string `json:"state"`
		Strategy  string `json:"strategy"`
		Transport string `json:"transport"`
		Endpoint  string `json:"endpoint"`
		Since     int64  `json:"since"`
		Rx        int64  `json:"rx"`
		Tx        int64  `json:"tx"`
	}
	if core != nil {
		_ = json.Unmarshal([]byte(core.Status()), &st)
	}
	b.mu.Lock()
	s := &b.state
	if s.State == "connected" || s.State == "reconnecting" {
		s.Strategy, s.Transport, s.Endpoint = st.Strategy, st.Transport, st.Endpoint
		s.Rx, s.Tx = st.Rx, st.Tx
		if s.Since == 0 {
			s.Since = time.Now().UnixMilli()
		}
	}
	snap := *s
	b.mu.Unlock()
	b.emit("rahyab:state", snap)
	if onStateChange != nil {
		onStateChange(snap)
	}
}

// onStateChange lets main update the tray.
var onStateChange func(State)

func (b *Backend) setPhase(state, phase string) {
	b.mu.Lock()
	b.state.State, b.state.Phase = state, phase
	b.mu.Unlock()
	b.refresh()
}

// ---- UI API -------------------------------------------------------------

// GetState returns the current connection state.
func (b *Backend) GetState() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// GetSettings returns the stored settings.
func (b *Backend) GetSettings() Settings {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.settings
}

// SaveSettings stores settings; connection changes apply on next connect,
// split rules immediately.
func (b *Backend) SaveSettings(s Settings) (Settings, error) {
	s.normalize()
	b.mu.Lock()
	old := b.settings
	b.settings = s
	if b.state.State == "stopped" {
		b.state.Mode = s.Mode
	}
	core := b.core
	b.mu.Unlock()
	if s.Split != old.Split || s.CustomRules != old.CustomRules {
		if err := core.SetSplit(s.Split, s.CustomRules); err != nil {
			b.mu.Lock()
			b.settings.Split, b.settings.CustomRules = old.Split, old.CustomRules
			b.mu.Unlock()
			return old, err
		}
	}
	if s.Autostart != old.Autostart {
		if err := autostart.Set(s.Autostart); err != nil {
			b.logf("autostart: %v", err)
		}
	}
	data, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(b.settingsPath(), data, 0o600); err != nil {
		return s, err
	}
	b.refresh()
	return s, nil
}

// GetInfo returns version and platform capabilities.
func (b *Backend) GetInfo() Info {
	core := b.c()
	sid, _ := helperctl.UserSID()
	_, herr := helperctl.HelperPath()
	b.mu.Lock()
	n := b.network
	b.mu.Unlock()
	return Info{
		Version:         Version,
		CoreVersion:     core.Version(),
		CatalogVersion:  core.CatalogVersion(),
		DataDir:         b.dataDir,
		OS:              runtime.GOOS,
		TUNSupported:    herr == nil,
		HelperInstalled: sid != "" && helperctl.Installed(sid),
		ProxySupported:  b.sys.Supported(),
		Network:         n.Interface,
		Caps:            core.Caps(),
		SourceURL:       SourceURL,
	}
}

// Logs returns the recent log lines.
func (b *Backend) Logs() []string {
	b.logMu.Lock()
	defer b.logMu.Unlock()
	return append([]string(nil), b.logs...)
}

// LogFile is the path of the persistent log (for bug reports).
func (b *Backend) LogFile() string { return filepath.Join(b.dataDir, "rahyab.log") }

// ShowLogFile opens the file manager at the log file.
func (b *Backend) ShowLogFile() error {
	if b.openPath == nil {
		return errors.New("not available")
	}
	b.logMu.Lock()
	if b.logFile != nil {
		_ = b.logFile.Sync()
	}
	b.logMu.Unlock()
	return b.openPath(b.LogFile())
}

// Strategies returns the catalog as JSON (same format as Android).
func (b *Backend) Strategies() string { return b.c().Strategies() }

// Results returns the per-network strategy results as JSON.
func (b *Backend) Results() string { return b.c().Results() }

// ClearResults forgets measured results (all networks if all).
func (b *Backend) ClearResults(all bool) { b.c().ClearResults(all) }

// Scan probes strategies; optionsJSON as in the core ({"transports":..}).
func (b *Backend) Scan(optionsJSON string) (string, error) {
	if optionsJSON == "" {
		list, _ := b.GetSettings().transports()
		raw, _ := json.Marshal(map[string]any{"transports": splitList(list)})
		optionsJSON = string(raw)
	}
	return b.c().Scan(optionsJSON)
}

// CancelScan stops a running scan.
func (b *Backend) CancelScan() { b.c().CancelScan() }

// Diagnose runs the network checks and returns a JSON report.
func (b *Backend) Diagnose() string { return b.c().Diagnose() }

// Rivals lists running programs that conflict with Rahyab.
func (b *Backend) Rivals() []rivals.Rival {
	exe, _ := os.Executable()
	r, err := rivals.Detect(filepath.Base(exe), helperctl.HelperExe)
	if err != nil {
		b.logf("rivals: %v", err)
	}
	if r == nil {
		r = []rivals.Rival{}
	}
	return r
}

// Account returns the WARP account summary (JSON).
func (b *Backend) Account() string { return b.c().Account() }

// SetLicense applies a WARP+ key.
func (b *Backend) SetLicense(key string) error { return b.c().SetLicense(strings.TrimSpace(key)) }

// ResetAccount drops the WARP registration of the current protocol family.
func (b *Backend) ResetAccount() error {
	_, fam := b.GetSettings().transports()
	return b.c().ResetAccount(fam)
}

// UpdateCatalog fetches a signed strategy catalog.
func (b *Backend) UpdateCatalog() (string, error) { return b.c().UpdateCatalog() }

// InstallHelper enables TUN mode: one UAC prompt.
func (b *Backend) InstallHelper() error {
	sid, err := helperctl.UserSID()
	if err != nil {
		return err
	}
	if err := helperctl.Install(sid); err != nil {
		return err
	}
	b.logf("TUN helper installed")
	return nil
}

// UninstallHelper removes the TUN helper task.
func (b *Backend) UninstallHelper() error {
	sid, err := helperctl.UserSID()
	if err != nil {
		return err
	}
	return helperctl.Uninstall(sid)
}

// Toggle connects or disconnects (tray, hotkey).
func (b *Backend) Toggle() {
	if b.GetState().State == "stopped" {
		go func() { _ = b.Connect() }()
	} else {
		b.Disconnect()
	}
}

// Connect brings the tunnel up in the configured mode. It blocks until
// connected or failed; Disconnect cancels it.
func (b *Backend) Connect() (err error) {
	b.mu.Lock()
	if !b.settings.TOSAccepted {
		b.mu.Unlock()
		return errors.New("tos-not-accepted")
	}
	if b.state.State != "stopped" {
		b.mu.Unlock()
		return errors.New("already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	s := b.settings
	b.state = State{State: "connecting", Phase: "preparing", Mode: s.Mode}
	b.mu.Unlock()
	b.refresh()

	defer func() {
		if err == nil {
			return
		}
		if ctx.Err() != nil { // Disconnect pressed: clean up what we started
			err = errors.New("cancelled")
			b.teardown("")
			return
		}
		b.logf("connect failed: %v", err)
		b.teardown(err.Error())
	}()

	if n, nerr := netid.Current("Rahyab"); nerr == nil {
		b.mu.Lock()
		b.network = n
		b.mu.Unlock()
	}
	iface := ""
	if s.Mode == "tun" {
		b.mu.Lock()
		iface = b.network.Interface
		b.mu.Unlock()
		if iface == "" {
			return errors.New("no network connection")
		}
	}
	if err := b.ensureCore(iface); err != nil {
		return err
	}
	core := b.c()
	b.mu.Lock()
	core.SetNetwork(b.network.ID)
	b.mu.Unlock()
	if err := core.SetSplit(s.Split, s.CustomRules); err != nil {
		return err
	}

	transports, family := s.transports()
	b.setPhase("connecting", "registering")
	if err := core.Register(family); err != nil {
		return fmt.Errorf("register: %w", err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if s.Mode == "tun" {
		err = b.connectTUN(ctx, core, s, transports, family)
	} else {
		err = b.connectProxy(ctx, core, s, transports)
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	b.mu.Lock()
	b.state.State, b.state.Phase, b.state.Since = "connected", "", time.Now().UnixMilli()
	b.cancel = nil
	mon := make(chan struct{})
	b.monitor = mon
	b.mu.Unlock()
	go b.watch(mon)
	b.refresh()
	return nil
}

func (b *Backend) connectProxy(ctx context.Context, core *mobile.Core, s Settings, transports string) error {
	b.setPhase("connecting", "connecting")
	addr, err := core.StartSOCKS(fmt.Sprintf("127.0.0.1:%d", s.SOCKSPort), s.Strategy, transports)
	if err != nil {
		// Port taken (another proxy): fall back to any free port.
		addr, err = core.StartSOCKS("127.0.0.1:0", s.Strategy, transports)
		if err != nil {
			return err
		}
	}
	dial, err := httpproxy.SOCKS5(addr)
	if err != nil {
		return err
	}
	hp := &httpproxy.Server{Dial: dial, Logf: b.logf}
	if s.Split == "ir" {
		hp.Bypass = []string{"*.ir"}
	}
	if err := hp.Listen(""); err != nil {
		return err
	}
	b.mu.Lock()
	b.proxy = hp
	b.state.SOCKS, b.state.HTTP = addr, hp.Addr()
	b.mu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.SystemProxy && b.sys.Supported() {
		if err := b.sys.Apply(hp.PACURL()); err != nil {
			return fmt.Errorf("system proxy: %w", err)
		}
		b.logf("system proxy -> %s", hp.PACURL())
	}
	return nil
}

// warpRanges stay outside the tunnel even if the socket binding fails, so
// WARP traffic can never loop into the adapter it carries.
var warpRanges = []string{
	"162.159.192.0/22", "162.159.198.0/24", "162.159.204.0/24",
	"188.114.96.0/22", "162.159.137.0/24", "162.159.138.0/24",
}

func (b *Backend) connectTUN(ctx context.Context, core *mobile.Core, s Settings, transports, family string) error {
	sid, err := helperctl.UserSID()
	if err != nil {
		return err
	}
	if !helperctl.Installed(sid) {
		return errors.New("helper-not-installed")
	}
	addrsJSON, err := core.Addresses(family)
	if err != nil {
		return err
	}
	var addrs []string
	_ = json.Unmarshal([]byte(addrsJSON), &addrs)
	if s.Protocol == "auto" { // WG failover only if both accounts share addresses
		if wg, werr := core.Addresses("wireguard"); werr == nil && wg == addrsJSON {
			transports += ",wireguard"
		}
	}
	routesJSON, err := core.TUNRoutes(4000, strings.Join(warpRanges, ","), !s.IPv6)
	if err != nil {
		return err
	}
	var routes struct{ V4, V6 []string }
	if err := json.Unmarshal([]byte(routesJSON), &routes); err != nil {
		return err
	}
	cfg := tunproto.Config{MTU: 1280, DNS: []string{"1.1.1.1", "1.0.0.1"}}
	for _, a := range addrs {
		if strings.Contains(a, ":") {
			if s.IPv6 {
				cfg.Addresses = append(cfg.Addresses, a+"/128")
			}
		} else {
			cfg.Addresses = append(cfg.Addresses, a+"/32")
		}
	}
	cfg.Routes = append(cfg.Routes, routes.V4...)
	if s.IPv6 {
		cfg.Routes = append(cfg.Routes, routes.V6...)
		cfg.DNS = append(cfg.DNS, "2606:4700:4700::1111")
	}
	b.setPhase("connecting", "adapter")
	dev, err := helperctl.Open(ctx, sid, cfg)
	if err != nil {
		return err
	}
	if w, ok := dev.(interface{ Warnings() []string }); ok {
		for _, m := range w.Warnings() {
			b.logf("TUN helper: %s", m)
		}
	}
	b.mu.Lock()
	b.dev = dev
	b.mu.Unlock()
	b.setPhase("connecting", "connecting")
	// The core owns the device from here and closes it on stop.
	return core.StartDevice(dev, s.Strategy, transports)
}

// watch refreshes traffic counters and follows network changes.
func (b *Backend) watch(stop chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	tick := 0
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		b.refresh()
		if tick++; tick%5 != 0 {
			continue
		}
		n, err := netid.Current("Rahyab")
		if err != nil {
			continue
		}
		b.mu.Lock()
		old, mode, core := b.network, b.state.Mode, b.core
		b.network = n
		b.mu.Unlock()
		if n.ID == old.ID {
			continue
		}
		b.logf("network changed: %s -> %s", old.Interface, n.Interface)
		core.SetNetwork(n.ID)
		if mode == "tun" && n.Interface != old.Interface {
			// Sockets are bound to the old interface: reconnect.
			go func() {
				b.Disconnect()
				_ = b.Connect()
			}()
			return
		}
	}
}

// Disconnect stops everything and restores the system proxy.
func (b *Backend) Disconnect() {
	b.mu.Lock()
	if b.cancel != nil {
		b.cancel()
		b.cancel = nil
	}
	if b.state.State == "stopped" {
		b.mu.Unlock()
		return
	}
	b.state.State, b.state.Phase = "stopping", ""
	b.mu.Unlock()
	b.refresh()
	b.teardown("")
}

func (b *Backend) teardown(errMsg string) {
	if err := b.sys.Restore(); err != nil {
		b.logf("restore system proxy: %v", err)
	}
	b.mu.Lock()
	hp, dev, core, mon := b.proxy, b.dev, b.core, b.monitor
	b.proxy, b.dev, b.monitor, b.cancel = nil, nil, nil, nil
	b.mu.Unlock()
	if mon != nil {
		close(mon)
	}
	if hp != nil {
		_ = hp.Close()
	}
	if core != nil {
		core.Stop()
	}
	if dev != nil {
		_ = dev.Close() // usually already closed by the core
	}
	b.mu.Lock()
	keep := b.state.Error
	if errMsg != "" {
		keep = errMsg
	}
	b.state = State{State: "stopped", Mode: b.settings.Mode, Error: keep}
	b.mu.Unlock()
	b.refresh()
}

// Shutdown is called when the app quits (also at logoff).
func (b *Backend) Shutdown() {
	b.Disconnect()
	_ = b.sys.Restore()
	b.logMu.Lock()
	if b.logFile != nil {
		_ = b.logFile.Close()
		b.logFile = nil
	}
	b.logMu.Unlock()
}
