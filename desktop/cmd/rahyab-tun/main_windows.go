// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build windows

// Command rahyab-tun is the elevated TUN helper of Rahyab for Windows.
//
//	rahyab-tun install   --sid <SID>   (elevated, once) register the task
//	rahyab-tun uninstall --sid <SID>   (elevated) remove it
//	rahyab-tun serve     --sid <SID>   (run by Task Scheduler as SYSTEM)
//
// "serve" listens on a named pipe that only that user can open, accepts one
// connection, creates the wintun adapter with the addresses/routes/DNS the
// app sends, relays packets until the pipe closes, removes the adapter and
// exits. It does not contain the engine: WARP, desync and routing decisions
// stay in the unprivileged app.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/rahyab/rahyab-core/desktop/internal/tunproto"
)

// Version is set at build time (-X main.Version=...).
var Version = "dev"

const adapterName = "Rahyab"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: rahyab-tun install|uninstall|serve --sid SID")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	sid := fs.String("sid", "", "user SID")
	_ = fs.Parse(os.Args[2:])
	if !tunproto.ValidSID(*sid) {
		fmt.Fprintln(os.Stderr, "invalid --sid")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "install":
		err = install(*sid)
	case "uninstall":
		err = uninstall(*sid)
	case "serve":
		err = serve(*sid)
	case "version":
		fmt.Println(Version)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Print(err)
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func hidden(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c
}

func requireElevated() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("must run as administrator")
	}
	return nil
}

// installDir is where the task's executable must live: somewhere only
// administrators can write, or any user-level program could replace the
// helper and get SYSTEM. Taken from the known-folder API, not %ProgramFiles%,
// which the (unelevated) user controls.
func installDir() (string, error) {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(pf, "Rahyab", "tun"), nil
}

func underDir(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel)
}

func install(sid string) error {
	if err := requireElevated(); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	srcDir := filepath.Dir(self)
	if _, err := os.Stat(filepath.Join(srcDir, "wintun.dll")); err != nil {
		return errors.New("wintun.dll not found next to rahyab-tun.exe")
	}
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	exe := self
	workDir := srcDir
	// Installed under Program Files (installer): use in place, so upgrades
	// replace it. Portable copy: copy into an admin-only directory first.
	if !underDir(strings.ToLower(self), strings.ToLower(pf)) {
		dst, err := installDir()
		if err != nil {
			return err
		}
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		for _, f := range []string{"rahyab-tun.exe", "wintun.dll"} {
			if err := copyFile(filepath.Join(srcDir, f), filepath.Join(dst, f)); err != nil {
				return err
			}
		}
		exe = filepath.Join(dst, "rahyab-tun.exe")
		workDir = dst
	}
	// The XML goes into the admin-only directory too: in %TEMP% the user
	// could swap it between our write and schtasks' read.
	xmlPath := filepath.Join(workDir, "task-"+sid+".xml")
	if err := os.WriteFile(xmlPath, utf16File(taskXML(exe, sid)), 0o600); err != nil {
		return err
	}
	defer os.Remove(xmlPath)
	out, err := hidden("schtasks.exe", "/Create", "/TN", tunproto.TaskName(sid), "/XML", xmlPath, "/F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /Create: %v: %s", err, out)
	}
	return nil
}

func copyFile(src, dst string) error {
	if strings.EqualFold(src, dst) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// A running helper keeps its exe locked; move it aside first.
	_ = os.Remove(dst + ".old")
	_ = os.Rename(dst, dst+".old")
	return os.Rename(tmp, dst)
}

func uninstall(sid string) error {
	if err := requireElevated(); err != nil {
		return err
	}
	out, err := hidden("schtasks.exe", "/Delete", "/TN", tunproto.TaskName(sid), "/F").CombinedOutput()
	if err != nil && !strings.Contains(strings.ToLower(string(out)), "cannot find") {
		return fmt.Errorf("schtasks /Delete: %v: %s", err, out)
	}
	return nil
}

func openLog() {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return
	}
	dir = filepath.Join(dir, "Rahyab")
	if os.MkdirAll(dir, 0o755) != nil {
		return
	}
	f, err := os.Create(filepath.Join(dir, "tun-helper.log"))
	if err != nil {
		return
	}
	log.SetOutput(f)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
}

func serve(sid string) error {
	openLog()
	log.Printf("rahyab-tun %s serving %s", Version, sid)
	ln, err := winio.ListenPipe(tunproto.PipeName(sid), &winio.PipeConfig{
		// Only SYSTEM and the one user; nobody else on the machine.
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GRGW;;;" + sid + ")",
		InputBufferSize:    256 << 10,
		OutputBufferSize:   256 << 10,
	})
	if err != nil {
		return fmt.Errorf("listen pipe: %w", err)
	}
	// Exit if the app never connects.
	timer := time.AfterFunc(60*time.Second, func() { ln.Close() })
	conn, err := ln.Accept()
	timer.Stop()
	ln.Close() // one client per helper run
	if err != nil {
		return fmt.Errorf("accept: %w", err)
	}
	defer conn.Close()
	return handle(conn, sid)
}

func handle(conn net.Conn, sid string) error {
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	r := bufio.NewReaderSize(conn, 256<<10)
	var cfg tunproto.Config
	if err := tunproto.ReadJSONLine(r, &cfg); err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	reply := func(err error) {
		rep := tunproto.Reply{OK: err == nil, Name: adapterName, Version: Version}
		if err != nil {
			rep.Error = err.Error()
		}
		_ = tunproto.WriteJSONLine(conn, rep)
	}
	p, err := cfg.Validate()
	if err != nil {
		reply(err)
		return err
	}
	guid, err := windows.GUIDFromString(adapterGUID(sid))
	if err != nil {
		reply(err)
		return err
	}
	tun.WintunStaticRequestedGUID = &guid
	dev, err := tun.CreateTUN(adapterName, p.MTU)
	if err != nil {
		// A stale adapter from a crash can block creation for a moment.
		time.Sleep(time.Second)
		dev, err = tun.CreateTUN(adapterName, p.MTU)
	}
	if err != nil {
		err = fmt.Errorf("create adapter: %w", err)
		reply(err)
		return err
	}
	defer dev.Close()
	luid := winipcfg.LUID(dev.(*tun.NativeTun).LUID())
	if err := configure(luid, p); err != nil {
		err = fmt.Errorf("configure adapter: %w", err)
		reply(err)
		return err
	}
	reply(nil)
	_ = conn.SetDeadline(time.Time{})
	log.Printf("adapter up: %d addresses, %d routes", len(p.Addresses), len(p.Routes))
	relay(conn, r, dev)
	log.Print("pipe closed, removing adapter")
	return nil
}

func configure(luid winipcfg.LUID, p tunproto.Parsed) error {
	for _, fam := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		is4 := fam == windows.AF_INET
		var addrs, routes []netip.Prefix
		for _, a := range p.Addresses {
			if a.Addr().Is4() == is4 {
				addrs = append(addrs, a)
			}
		}
		for _, rt := range p.Routes {
			if rt.Addr().Is4() == is4 {
				routes = append(routes, rt)
			}
		}
		var dns []netip.Addr
		for _, d := range p.DNS {
			if d.Is4() == is4 {
				dns = append(dns, d)
			}
		}
		if len(addrs) == 0 {
			continue
		}
		if err := luid.SetIPAddressesForFamily(fam, addrs); err != nil {
			return fmt.Errorf("addresses: %w", err)
		}
		nh := netip.IPv4Unspecified()
		if !is4 {
			nh = netip.IPv6Unspecified()
		}
		rd := make([]*winipcfg.RouteData, 0, len(routes))
		for _, rt := range routes {
			rd = append(rd, &winipcfg.RouteData{Destination: rt, NextHop: nh, Metric: 0})
		}
		if err := luid.SetRoutesForFamily(fam, rd); err != nil {
			return fmt.Errorf("routes: %w", err)
		}
		if ipif, err := luid.IPInterface(fam); err == nil {
			// Lowest metric: Windows asks this adapter's DNS first, so names
			// are not resolved by the (poisoned) network resolver.
			ipif.UseAutomaticMetric = false
			ipif.Metric = 0
			ipif.NLMTU = uint32(p.MTU)
			ipif.DadTransmits = 0
			ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
			if err := ipif.Set(); err != nil {
				return fmt.Errorf("interface: %w", err)
			}
		}
		if err := luid.SetDNS(fam, dns, nil); err != nil {
			return fmt.Errorf("dns: %w", err)
		}
	}
	return nil
}

// relay copies packets between the pipe and the adapter until either fails.
func relay(conn net.Conn, r *bufio.Reader, dev tun.Device) {
	done := make(chan struct{}, 2)
	go func() { // adapter -> app
		defer func() { done <- struct{}{} }()
		w := bufio.NewWriterSize(conn, 256<<10)
		n := dev.BatchSize()
		bufs := make([][]byte, n)
		for i := range bufs {
			bufs[i] = make([]byte, tunproto.MaxPacket)
		}
		sizes := make([]int, n)
		for {
			cnt, err := dev.Read(bufs, sizes, 0)
			for i := 0; i < cnt; i++ {
				if werr := tunproto.WriteFrame(w, bufs[i][:sizes[i]]); werr != nil {
					return
				}
			}
			if cnt > 0 && w.Flush() != nil {
				return
			}
			if err != nil {
				if errors.Is(err, tun.ErrTooManySegments) {
					continue
				}
				return
			}
		}
	}()
	go func() { // app -> adapter
		defer func() { done <- struct{}{} }()
		buf := make([]byte, tunproto.MaxPacket)
		for {
			n, err := tunproto.ReadFrame(r, buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			if _, err := dev.Write([][]byte{buf[:n]}, 0); err != nil {
				log.Printf("adapter write: %v", err)
			}
		}
	}()
	<-done
	conn.Close()
	dev.Close()
	<-done
}
