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
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/tunnel"
	"github.com/rahyab/rahyab-core/warp"
)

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
  version

global flags:
`

type globals struct {
	data, network, custom, zapret, iface string
	noRaw, verbose, jsonOut              bool
}

func main() {
	var g globals
	fs := flag.NewFlagSet("rahyab", flag.ExitOnError)
	def := defaultDataDir()
	fs.StringVar(&g.data, "data", def, "state directory (account, results)")
	fs.StringVar(&g.network, "network", "default", "network id; results are kept per network (e.g. mci, irancell, home-wifi)")
	fs.StringVar(&g.custom, "custom", "", "file with custom strategies (text format)")
	fs.StringVar(&g.zapret, "zapret", "", "directory with nfqws2/winws2 for root-only strategies")
	fs.StringVar(&g.iface, "iface", "", "bind tunnel sockets to this interface (protects them from a system VPN)")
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
	if cmd == "version" {
		fmt.Println(version)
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
		_ = fl.Parse(args)
		o := engine.ConnectOptions{
			Strategy: *sid, Transports: split(*trs), AutoFailover: *failover, Verify: true,
			OnState: func(state, detail string) { logger.Printf("%s %s", state, detail) },
		}
		if *tunFD >= 0 {
			dev, err := tunnel.TUNFromFD(*tunFD, 1280)
			if err != nil {
				return err
			}
			o.Device = dev
			o.Verify = false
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
	}
	return fmt.Errorf("unknown command %q (run rahyab -h)", cmd)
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
