// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package rawengine runs the zapret2 packet engine (nfqws2 on Linux/Android
// with root, winws2 on Windows as administrator) for exactly one tunnel
// endpoint. This unlocks the techniques that need forged packets: fakes with
// bad checksum / md5sig / shifted sequence numbers, seqovl, true
// multidisorder, IP fragmentation, ...
//
// The core never links zapret2 code; it starts the external binary (MIT
// licensed, shipped by the integrator) with a generated command line and a
// firewall rule limited to the endpoint's 5-tuple, and removes both on Stop.
package rawengine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Target is the tunnel endpoint the engine must process.
type Target struct {
	Addr netip.AddrPort
	UDP  bool
}

// Config locates the engine.
type Config struct {
	Bin      string // path to nfqws2 / winws2.exe
	LuaDir   string // directory with zapret-lib.lua and zapret-antidpi.lua; default <bin>/lua or <bin>/../lua
	QueueNum uint16 // NFQUEUE number (Linux), default 271
	FWMark   uint32 // mark the engine sets on its own packets, default 0x40000000
	Table    string // nftables table name, default "rahyab"
	Logf     func(format string, args ...any)
	// Run executes helper commands (nft); replaceable in tests.
	Run func(name string, args ...string) error
}

func (c *Config) defaults() {
	if c.QueueNum == 0 {
		c.QueueNum = 271
	}
	if c.FWMark == 0 {
		c.FWMark = 0x40000000
	}
	if c.Table == "" {
		c.Table = "rahyab"
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	if c.Run == nil {
		c.Run = func(name string, args ...string) error {
			out, err := exec.Command(name, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			return nil
		}
	}
	if c.LuaDir == "" && c.Bin != "" {
		dir := filepath.Dir(c.Bin)
		for _, cand := range []string{filepath.Join(dir, "lua"), filepath.Join(dir, "..", "lua"), filepath.Join(dir, "..", "..", "lua")} {
			if _, err := os.Stat(filepath.Join(cand, "zapret-lib.lua")); err == nil {
				c.LuaDir = cand
				break
			}
		}
	}
}

// Args builds the engine command line for a target and a zapret2 profile.
func Args(c Config, t Target, profile string, goos string) []string {
	c.defaults()
	var a []string
	if goos != "windows" {
		a = append(a, "--qnum="+strconv.Itoa(int(c.QueueNum)), fmt.Sprintf("--fwmark=0x%x", c.FWMark))
	}
	if c.LuaDir != "" {
		a = append(a, "--lua-init=@"+filepath.Join(c.LuaDir, "zapret-lib.lua"),
			"--lua-init=@"+filepath.Join(c.LuaDir, "zapret-antidpi.lua"))
	}
	port := strconv.Itoa(int(t.Addr.Port()))
	ip := t.Addr.Addr().Unmap()
	if goos == "windows" {
		if t.UDP {
			a = append(a, "--wf-udp-out="+port)
		} else {
			a = append(a, "--wf-tcp-out="+port)
		}
		field := "ip"
		if ip.Is6() {
			field = "ipv6"
		}
		a = append(a, fmt.Sprintf("--wf-raw-filter=(%s.DstAddr==%s or %s.SrcAddr==%s)", field, ip, field, ip))
	}
	if t.UDP {
		a = append(a, "--filter-udp="+port)
	} else {
		a = append(a, "--filter-tcp="+port)
	}
	a = append(a, "--ipset-ip="+ip.String())
	return append(a, strings.Fields(profile)...)
}

// NFTRules returns the nft commands that queue the endpoint's packets, and
// the command that removes them.
func NFTRules(c Config, t Target) (add [][]string, del []string) {
	c.defaults()
	ip := t.Addr.Addr().Unmap()
	fam := "ip"
	if ip.Is6() {
		fam = "ip6"
	}
	proto := "tcp"
	if t.UDP {
		proto = "udp"
	}
	port := strconv.Itoa(int(t.Addr.Port()))
	q := strconv.Itoa(int(c.QueueNum))
	mark := fmt.Sprintf("0x%x", c.FWMark)
	tbl := c.Table
	add = [][]string{
		{"add", "table", "inet", tbl},
		{"add", "chain", "inet", tbl, "post", "{ type filter hook postrouting priority 101; policy accept; }"},
		{"add", "chain", "inet", tbl, "pre", "{ type filter hook prerouting priority -101; policy accept; }"},
		{"add", "rule", "inet", tbl, "post", "meta", "mark", "and", mark, "==", "0", fam, "daddr", ip.String(),
			proto, "dport", port, "ct", "original", "packets", "1-12", "queue", "num", q, "bypass"},
		{"add", "rule", "inet", tbl, "pre", fam, "saddr", ip.String(),
			proto, "sport", port, "ct", "reply", "packets", "1-6", "queue", "num", q, "bypass"},
	}
	return add, []string{"delete", "table", "inet", tbl}
}

// Engine is a running zapret2 process.
type Engine struct {
	cfg     Config
	cmd     *exec.Cmd
	cleanup func()
	done    chan struct{}
	err     error
	once    sync.Once
}

// ErrUnsupported is returned on platforms without an engine.
var ErrUnsupported = errors.New("rawengine: not supported on this platform")

// Start launches the engine for target with the given zapret2 profile.
func Start(ctx context.Context, cfg Config, t Target, profile string) (*Engine, error) {
	cfg.defaults()
	if cfg.Bin == "" {
		return nil, errors.New("rawengine: engine binary not configured")
	}
	goos := runtime.GOOS
	if goos != "linux" && goos != "android" && goos != "windows" {
		return nil, ErrUnsupported
	}
	e := &Engine{cfg: cfg, done: make(chan struct{}), cleanup: func() {}}
	if goos != "windows" {
		add, del := NFTRules(cfg, t)
		_ = cfg.Run("nft", del...) // stale table from a crash
		for _, r := range add {
			if err := cfg.Run("nft", r...); err != nil {
				_ = cfg.Run("nft", del...)
				return nil, err
			}
		}
		e.cleanup = func() { _ = cfg.Run("nft", del...) }
	}
	args := Args(cfg, t, profile, goos)
	cmd := exec.CommandContext(ctx, cfg.Bin, args...)
	stdout, _ := cmd.StdoutPipe()
	cmd.Stderr = cmd.Stdout
	cfg.Logf("rawengine: %s %s", cfg.Bin, strings.Join(args, " "))
	if err := cmd.Start(); err != nil {
		e.cleanup()
		return nil, err
	}
	e.cmd = cmd
	go pipeLog(stdout, cfg.Logf)
	go func() {
		e.err = cmd.Wait()
		close(e.done)
	}()
	select {
	case <-e.done: // exited immediately: bad arguments, no permission, ...
		e.cleanup()
		return nil, fmt.Errorf("rawengine: engine exited: %v", e.err)
	case <-time.After(400 * time.Millisecond):
	}
	return e, nil
}

func pipeLog(r io.Reader, logf func(string, ...any)) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		logf("zapret2: %s", sc.Text())
	}
}

// Stop terminates the engine and removes the firewall rules.
func (e *Engine) Stop() error {
	e.once.Do(func() {
		if e.cmd != nil && e.cmd.Process != nil {
			_ = e.cmd.Process.Signal(os.Interrupt)
			select {
			case <-e.done:
			case <-time.After(2 * time.Second):
				_ = e.cmd.Process.Kill()
				<-e.done
			}
		}
		e.cleanup()
	})
	return nil
}

// Done is closed when the engine process exits.
func (e *Engine) Done() <-chan struct{} { return e.done }
