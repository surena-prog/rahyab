// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Command rahyab is the command line front-end of the Rahyab core: register
// a WARP device, scan anti-censorship strategies, and connect as a SOCKS5
// proxy or on a TUN device.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/rahyab/rahyab-core/engine"
	"github.com/rahyab/rahyab-core/netx"
	"github.com/rahyab/rahyab-core/routing"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/tunnel"
	"github.com/rahyab/rahyab-core/update"
	"github.com/rahyab/rahyab-core/warp"
)

// legalNotice is printed by "rahyab version" (GPL-3.0 "Appropriate Legal Notices").
const legalNotice = `Copyright (C) 2026 The Rahyab Authors
License GPL-3.0-or-later <https://www.gnu.org/licenses/gpl-3.0.html>
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
Third-party licenses: THIRD_PARTY_LICENSES.txt in the source distribution.
`

var version = "0.1.0-dev"

var logger = log.Default()

const usage = `rahyab %s — Cloudflare WARP with anti-DPI strategies

usage: rahyab [global flags] <command> [flags]

commands:
  caps                     show what this device/process can do
  strategies               list strategies and whether they can run here
  register                 create the WARP device(s)  (needs --accept-tos)
  license <key>            apply a WARP+ license key
  scan                     test strategies and remember what works on this network
  test <strategy-id>       test one strategy
  endpoints                find reachable WireGuard endpoints (handshake probe)
  connect                  connect (SOCKS5 proxy, or TUN with --tun-fd)
  export-wg                print the WireGuard profile as a wg-quick config
  results                  show remembered results for the network
  report                   diagnose the network (DPI/blocking) and print a shareable report
  routes                   print the TUN routes for split routing (Iranian IPs direct)
  update                   install a signed catalog bundle (-file or the -update-url mirrors)
  keygen                   create an Ed25519 key pair for signing bundles (product owner)
  sign                     sign a catalog bundle (product owner)
  version

global flags:
`

type globals struct {
	data, network, custom, zapret, iface string
	updateKeys, updateURLs               string
	mss                                  int
	noRaw, verbose, jsonOut              bool
}

// Trusted bundle keys and mirrors; release builds set them with
// -ldflags "-X main.updateKeys=... -X main.updateURLs=...".
var updateKeys, updateURLs string

func main() {
	var g globals
	fs := flag.NewFlagSet("rahyab", flag.ExitOnError)
	def := defaultDataDir()
	fs.StringVar(&g.data, "data", def, "state directory (account, results)")
	fs.StringVar(&g.network, "network", "default", "network id; results are kept per network (e.g. mci, irancell, home-wifi)")
	fs.StringVar(&g.custom, "custom", "", "file with custom strategies (text format)")
	fs.StringVar(&g.zapret, "zapret", "", "directory with nfqws2/winws2 for root-only strategies")
	fs.StringVar(&g.iface, "iface", "", "bind tunnel sockets to this interface (protects them from a system VPN)")
	fs.StringVar(&g.updateKeys, "update-key", updateKeys, "trusted Ed25519 public keys for catalog bundles (comma separated, base64)")
	fs.StringVar(&g.updateURLs, "update-url", updateURLs, "catalog bundle mirrors (comma separated)")
	fs.IntVar(&g.mss, "mss", 0, "TCP MSS clamp for MASQUE HTTP/3 (0 = 1160, -1 = off)")
	fs.BoolVar(&g.noRaw, "no-raw", false, "never use the root engine")
	fs.BoolVar(&g.verbose, "v", false, "verbose logs")
	fs.BoolVar(&g.jsonOut, "json", false, "JSON output")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), usage, version)
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])
	if fs.NArg() == 0 {
		fs.Usage()
		os.Exit(2)
	}
	cmd, args := fs.Arg(0), fs.Args()[1:]
	// Libraries (connect-ip-go, quic-go) log through the standard logger;
	// keep that for -v and give the CLI its own logger.
	logger = log.New(os.Stderr, "", log.LstdFlags)
	if !g.verbose {
		log.SetOutput(io.Discard)
		_ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	}
	switch cmd {
	case "version":
		fmt.Printf("rahyab %s\n%s", version, legalNotice)
		return
	case "keygen", "sign", "routes":
		// Offline commands: no engine, no state directory.
		if err := offline(os.Stdout, cmd, args); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, g, cmd, args); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func defaultDataDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "rahyab")
	}
	return ".rahyab"
}

func newEngine(g globals) (*engine.Engine, error) {
	custom := ""
	if g.custom != "" {
		b, err := os.ReadFile(g.custom)
		if err != nil {
			return nil, err
		}
		custom = string(b)
	}
	logf := func(string, ...any) {}
	if g.verbose {
		logf = logger.Printf
	}
	return engine.New(engine.Config{
		DataDir:    g.data,
		Dialer:     &netx.Dialer{Interface: g.iface},
		ZapretDir:  g.zapret,
		NoRaw:      g.noRaw,
		Custom:     custom,
		NetworkID:  g.network,
		DeviceName: "rahyab",
		UpdateKeys: split(g.updateKeys),
		UpdateURLs: split(g.updateURLs),
		ClampMSS:   g.mss,
		Logf:       logf,
		OnEvent: func(ev engine.Event) {
			if g.verbose {
				logger.Printf("[%s] %s %s %s", ev.Type, ev.Strategy, ev.Endpoint, ev.Message)
			}
		},
	})
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func run(ctx context.Context, g globals, cmd string, args []string) error {
	e, err := newEngine(g)
	if err != nil {
		return err
	}
	switch cmd {
	case "caps":
		c := e.Caps()
		if g.jsonOut {
			return printJSON(c)
		}
		fmt.Printf("TCP TTL (disorder):      %v\nUDP TTL (low-ttl fakes): %v\nTCP OOB byte:            %v\nroot/admin:              %v\nraw engine:              %v %s\n",
			c.TCPTTL, c.UDPTTL, c.OOB, c.Root, c.RawEngine, c.RawEngineBin)
		return nil

	case "strategies":
		fl := flag.NewFlagSet(cmd, flag.ExitOnError)
		raw := fl.Bool("raw", false, "print in text format (for editing / sharing)")
		_ = fl.Parse(args)
		runnable, skipped := e.Strategies()
		if *raw {
			for _, s := range runnable {
				fmt.Println(s.String())
			}
			return nil
		}
		if g.jsonOut {
			return printJSON(map[string]any{"runnable": runnable, "skipped": skipped})
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tTRANSPORT\tNAME\tSTATUS")
		for _, s := range runnable {
			fmt.Fprintf(tw, "%s\t%s\t%s\tok\n", s.ID, s.Transport, s.Name)
		}
		ids := make([]string, 0, len(skipped))
		for id := range skipped {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			fmt.Fprintf(tw, "%s\t\t\tskipped: %s\n", id, skipped[id])
		}
		return tw.Flush()

	case "register":
		fl := flag.NewFlagSet(cmd, flag.ExitOnError)
		tr := fl.String("transport", "all", "masque, wireguard or all")
		tos := fl.Bool("accept-tos", false, "I accept the Cloudflare WARP terms of service (https://www.cloudflare.com/application/terms/)")
		_ = fl.Parse(args)
		if !*tos {
			return errors.New("registration creates a Cloudflare WARP device: read https://www.cloudflare.com/application/terms/ and pass --accept-tos")
		}
		var list []warp.Transport
		switch *tr {
		case "all":
			list = []warp.Transport{warp.MasqueH3, warp.WireGuard}
		default:
			t, err := warp.ParseTransport(*tr)
			if err != nil {
				return err
			}
			list = []warp.Transport{t}
		}
		for _, t := range list {
			if err := e.EnsureAccount(ctx, t); err != nil {
				return fmt.Errorf("%s: %w", t, err)
			}
			kind := "masque"
			if t == warp.WireGuard {
				kind = "wireguard"
			}
			fmt.Printf("%s device ready\n", kind)
		}
		return nil

	case "license":
		if len(args) != 1 {
			return errors.New("usage: rahyab license <key>")
		}
		return e.SetLicense(ctx, args[0])

	case "scan":
		fl := flag.NewFlagSet(cmd, flag.ExitOnError)
		quick := fl.Bool("quick", false, "stop after -want confirmed strategies")
		want := fl.Int("want", 3, "confirmed strategies wanted in quick mode")
		trs := fl.String("transport", "", "comma separated: masque-h3,masque-h2,wireguard")
		tags := fl.String("tags", "", "comma separated tags")
		ids := fl.String("ids", "", "comma separated strategy ids")
		timeout := fl.Duration("timeout", 15*time.Second, "per attempt")
		confirm := fl.Bool("confirm", false, "test every success twice (always on with -quick)")
		_ = fl.Parse(args)
		res, err := e.Scan(ctx, engine.ScanOptions{
			Quick: *quick, Want: *want, Transports: split(*trs), Tags: split(*tags), IDs: split(*ids),
			Timeout: *timeout, Confirm: *confirm,
			OnResult: func(r engine.TestResult) {
				if !g.jsonOut {
					printResult(os.Stdout, r)
				}
			},
		})
		if g.jsonOut {
			_ = printJSON(res)
		}
		if err != nil {
			return err
		}
		if best := e.Best(); best != nil && !g.jsonOut {
			fmt.Printf("\nbest on %q: %s (%s)\n", e.NetworkID(), best.ID, best.Name)
		}
		return nil

	case "test":
		fl := flag.NewFlagSet(cmd, flag.ExitOnError)
		ep := fl.String("endpoint", "", "ip:port (default: rotate)")
		timeout := fl.Duration("timeout", 15*time.Second, "")
		_ = fl.Parse(args)
		if fl.NArg() != 1 {
			return errors.New("usage: rahyab test [-endpoint ip:port] <strategy-id>")
		}
		var s *strategy.Strategy
		runnable, skipped := e.Strategies()
		for _, x := range runnable {
			if x.ID == fl.Arg(0) {
				s = x
			}
		}
		if s == nil {
			if why, ok := skipped[fl.Arg(0)]; ok {
				return fmt.Errorf("%s cannot run here: %s", fl.Arg(0), why)
			}
			return fmt.Errorf("unknown strategy %q", fl.Arg(0))
		}
		var ap = warpParse(*ep, s.Transport)
		r := e.TestStrategy(ctx, s, ap, *timeout)
		if g.jsonOut {
			return printJSON(r)
		}
		printResult(os.Stdout, r)
		if !r.OK {
			return errors.New("test failed")
		}
		return nil

	case "endpoints":
		fl := flag.NewFlagSet(cmd, flag.ExitOnError)
		n := fl.Int("n", 200, "random endpoints to probe")
		c := fl.Int("c", 32, "concurrency")
		decoys := fl.String("decoys", "wg-junk-rnd5", "strategy whose decoys precede each probe ('' = none)")
		top := fl.Int("top", 10, "results to print")
		_ = fl.Parse(args)
		res, err := e.ScanEndpoints(ctx, *n, *c, *decoys)
		if err != nil {
			return err
		}
		if g.jsonOut {
			return printJSON(res)
		}
		for i, r := range res {
			if i == *top {
				break
			}
			fmt.Printf("%-24s %v\n", r.Endpoint, r.RTT.Round(time.Millisecond))
		}
		fmt.Printf("%d/%d endpoints answered\n", len(res), *n)
		return nil

	case "connect":
		fl := flag.NewFlagSet(cmd, flag.ExitOnError)
		sid := fl.String("strategy", "auto", "strategy id or auto")
		socks := fl.String("socks", "127.0.0.1:1080", "SOCKS5 listen address")
		user := fl.String("user", "", "SOCKS5 username")
		pass := fl.String("pass", "", "SOCKS5 password")
		tunFD := fl.Int("tun-fd", -1, "use an already configured TUN file descriptor instead of SOCKS5")
		failover := fl.Bool("failover", true, "switch strategy automatically when the link fails")
		trs := fl.String("transport", "", "restrict auto mode to these transports")
		splitMode := fl.String("split", "", "split routing: ir = Iranian sites/IPs direct (SOCKS mode); none")
		rulesFile := fl.String("rules-file", "", "routing rules file (overrides -split)")
		rulesText := fl.String("rules", "", "routing rules inline, ';' separated (overrides -split)")
		_ = fl.Parse(args)
		rules, err := loadRules(e, *splitMode, *rulesFile, *rulesText)
		if err != nil {
			return err
		}
		o := engine.ConnectOptions{
			Strategy: *sid, Transports: split(*trs), AutoFailover: *failover, Verify: true, Rules: rules,
			OnState: func(state, detail string) { logger.Printf("%s %s", state, detail) },
		}
		if *tunFD >= 0 {
			dev, err := tunnel.TUNFromFD(*tunFD, 1280)
			if err != nil {
				return err
			}
			o.Device = dev
			o.Verify = false
			if rules != nil {
				logger.Printf("note: in TUN mode split routing is done with routes (see: rahyab routes)")
				o.Rules = nil
			}
		} else {
			o.SOCKSAddr, o.SOCKSUser, o.SOCKSPassword = *socks, *user, *pass
		}
		ss, err := e.Connect(ctx, o)
		if err != nil {
			return err
		}
		defer ss.Close()
		if a := ss.SOCKSAddr(); a != "" {
			logger.Printf("SOCKS5 proxy on %s (TCP + UDP)", a)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ss.Done():
			return ss.Err()
		}

	case "export-wg":
		if err := e.EnsureAccount(ctx, warp.WireGuard); err != nil {
			return err
		}
		fmt.Print(e.Account().WireGuard.WGConfig(""))
		return nil

	case "results":
		if g.jsonOut {
			return printJSON(e.Store().Data[e.NetworkID()])
		}
		for _, id := range e.Store().Best(e.NetworkID()) {
			r := e.Store().Get(e.NetworkID(), id)
			fmt.Printf("%-18s ok=%d fail=%d avg=%.0fms confirmed=%v endpoint=%s\n", id, r.Successes, r.Failures, r.AvgLatencyMs, r.Confirmed, r.Endpoint)
		}
		return nil

	case "report":
		rep := e.Diagnose(ctx)
		if g.jsonOut {
			return printJSON(rep)
		}
		printReport(os.Stdout, rep)
		return nil

	case "update":
		fl := flag.NewFlagSet(cmd, flag.ExitOnError)
		file := fl.String("file", "", "import a bundle file instead of fetching")
		_ = fl.Parse(args)
		var b *update.Bundle
		if *file != "" {
			data, err := os.ReadFile(*file)
			if err != nil {
				return err
			}
			b, err = e.ImportCatalog(data)
			if err != nil {
				return err
			}
		} else {
			b, err = e.UpdateCatalog(ctx, nil)
			if errors.Is(err, update.ErrOld) {
				fmt.Printf("catalog is up to date (version %d)\n", e.CatalogVersion())
				return nil
			}
			if err != nil {
				return err
			}
		}
		list, _ := e.Strategies()
		fmt.Printf("installed catalog version %d (%d strategies)\n", b.Version, len(list))
		if b.Notes != "" {
			fmt.Println(b.Notes)
		}
		return nil
	}
	return fmt.Errorf("unknown command %q (run rahyab -h)", cmd)
}

// loadRules builds the router for connect. Order: inline > file > -split.
func loadRules(e *engine.Engine, mode, file, inline string) (*routing.Router, error) {
	text := ""
	switch {
	case inline != "":
		text = strings.ReplaceAll(inline, ";", "\n")
	case file != "":
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		text = string(b)
	case mode == "ir":
		text = e.Rules()
	case mode == "", mode == "none":
		return nil, nil
	default:
		return nil, fmt.Errorf("unknown -split %q (ir, none)", mode)
	}
	return routing.Parse(text)
}

func printReport(w io.Writer, r engine.Report) {
	fmt.Fprintf(w, "rahyab %s  %s  network=%s  catalog=v%d  %s\n", r.Core, r.OS, r.Network, r.Catalog, r.Time.Format(time.RFC3339))
	fmt.Fprintf(w, "registered: masque=%v wireguard=%v   caps: udp-ttl=%v tcp-ttl=%v oob=%v root=%v raw=%v\n\n",
		r.Registered["masque"], r.Registered["wireguard"], r.Caps.UDPTTL, r.Caps.TCPTTL, r.Caps.OOB, r.Caps.Root, r.Caps.RawEngine)
	sort.SliceStable(r.Checks, func(i, j int) bool { return r.Checks[i].Name < r.Checks[j].Name })
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CHECK\tTARGET\tRESULT\tMS\tDETAIL")
	for _, c := range r.Checks {
		res := "ok"
		if !c.OK {
			res = "FAIL"
			if c.Verdict != "" {
				res += " (" + c.Verdict + ")"
			}
		}
		d := c.Detail
		if len(d) > 60 {
			d = d[:57] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", c.Name, c.Target, res, c.Ms, d)
	}
	tw.Flush()
	if len(r.Best) > 0 {
		fmt.Fprintf(w, "\nbest strategies here: %s\n", strings.Join(r.Best, ", "))
	}
	fmt.Fprintln(w)
	for _, s := range r.Summary {
		fmt.Fprintln(w, "* "+s)
	}
}

// offline runs commands that need no engine.
func offline(out io.Writer, cmd string, args []string) error {
	switch cmd {
	case "keygen":
		priv, pub, err := update.GenerateKey()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "public:  %s\nprivate: %s\n# keep the private key offline; ship the public key in the app (-update-key)\n", pub, priv)
		return nil

	case "sign":
		fl := flag.NewFlagSet(cmd, flag.ContinueOnError)
		keyFile := fl.String("key", "", "file with the base64 private key (or env RAHYAB_SIGN_KEY)")
		ver := fl.Int64("version", 0, "bundle version, strictly increasing (default: unix time)")
		strat := fl.String("strategies", "", "strategy catalog file (full replacement; empty = keep built-in)")
		rules := fl.String("rules", "", "routing rules file")
		eps := fl.String("endpoints", "", "endpoints: transport=ip:port,ip:port;transport=...")
		notes := fl.String("notes", "", "release notes")
		days := fl.Int("expires-days", 0, "expire after N days (0 = never)")
		outFile := fl.String("o", "", "output file (default stdout)")
		if err := fl.Parse(args); err != nil {
			return err
		}
		key := os.Getenv("RAHYAB_SIGN_KEY")
		if *keyFile != "" {
			b, err := os.ReadFile(*keyFile)
			if err != nil {
				return err
			}
			key = strings.TrimSpace(string(b))
		}
		if key == "" {
			return errors.New("sign: -key or RAHYAB_SIGN_KEY required")
		}
		b := &update.Bundle{Version: *ver, Issued: time.Now().UTC(), Notes: *notes, MinCore: version}
		if b.Version == 0 {
			b.Version = b.Issued.Unix()
		}
		if *days > 0 {
			b.Expires = b.Issued.Add(time.Duration(*days) * 24 * time.Hour)
		}
		if *strat != "" {
			data, err := os.ReadFile(*strat)
			if err != nil {
				return err
			}
			// Refuse to publish a catalog that does not parse.
			bad := 0
			list, err := strategy.ParseList(string(data), func(line int, err error) {
				bad++
				fmt.Fprintf(os.Stderr, "strategies line %d: %v\n", line, err)
			})
			if err != nil || bad > 0 || len(list) == 0 {
				return errors.New("sign: strategy catalog has errors")
			}
			b.Strategies = string(data)
		}
		if *rules != "" {
			data, err := os.ReadFile(*rules)
			if err != nil {
				return err
			}
			if _, err := routing.Parse(string(data)); err != nil {
				return fmt.Errorf("sign: rules: %w", err)
			}
			b.Rules = string(data)
		}
		if *eps != "" {
			b.Endpoints = map[string]string{}
			for _, part := range strings.Split(*eps, ";") {
				t, list, ok := strings.Cut(part, "=")
				if !ok {
					return fmt.Errorf("sign: bad -endpoints part %q", part)
				}
				for _, a := range split(list) {
					if _, err := netip.ParseAddrPort(a); err != nil {
						return fmt.Errorf("sign: endpoint %q: %w", a, err)
					}
				}
				b.Endpoints[strings.TrimSpace(t)] = list
			}
		}
		data, err := update.Sign(b, key)
		if err != nil {
			return err
		}
		if *outFile == "" {
			_, err = out.Write(append(data, '\n'))
			return err
		}
		return os.WriteFile(*outFile, data, 0o644)

	case "routes":
		fl := flag.NewFlagSet(cmd, flag.ContinueOnError)
		rulesFile := fl.String("rules-file", "", "rules file (default: built-in Iran rules)")
		maxRoutes := fl.Int("max", 600, "route budget (0 = exact)")
		exclude := fl.String("exclude", "", "extra prefixes to keep outside the tunnel")
		no6 := fl.Bool("no-ipv6", false, "IPv4 routes only")
		count := fl.Bool("count", false, "print only the counts")
		if err := fl.Parse(args); err != nil {
			return err
		}
		text := routing.DefaultRulesIR
		if *rulesFile != "" {
			b, err := os.ReadFile(*rulesFile)
			if err != nil {
				return err
			}
			text = string(b)
		}
		r, err := routing.Parse(text)
		if err != nil {
			return err
		}
		o := routing.RouteOptions{MaxRoutes: *maxRoutes, NoIPv6: *no6}
		for _, x := range split(*exclude) {
			p, err := netip.ParsePrefix(x)
			if err != nil {
				return err
			}
			o.Exclude = append(o.Exclude, p)
		}
		v4, v6 := routing.TUNRoutes(r, o)
		if *count {
			fmt.Fprintf(out, "ipv4=%d ipv6=%d\n", len(v4), len(v6))
			return nil
		}
		for _, p := range append(v4, v6...) {
			fmt.Fprintln(out, p)
		}
		return nil
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func printResult(w io.Writer, r engine.TestResult) {
	if r.OK {
		c := ""
		if r.Confirmed {
			c = " confirmed"
		}
		fmt.Fprintf(w, "  OK   %-18s %-10s %-22s %4dms warp=%s colo=%s%s\n", r.Strategy, r.Transport, r.Endpoint, r.Latency.Milliseconds(), r.Warp, r.Colo, c)
		return
	}
	msg := r.Error
	if len(msg) > 110 {
		msg = msg[:110] + "…"
	}
	fmt.Fprintf(w, "  FAIL %-18s %-10s %-22s %s\n", r.Strategy, r.Transport, r.Endpoint, msg)
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func warpParse(s string, t warp.Transport) netip.AddrPort {
	if s == "" {
		return netip.AddrPort{}
	}
	def := uint16(443)
	if t == warp.WireGuard {
		def = 2408
	}
	ap, err := warp.ParseEndpoint(s, def)
	if err != nil {
		logger.Printf("ignoring endpoint: %v", err)
	}
	return ap
}
