// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

// Command rahyab-tun is the privileged TUN helper of Rahyab for Linux.
//
//	rahyab-tun install --uid UID --gid GID   (as root via pkexec, once)
//	rahyab-tun uninstall                     (as root via pkexec)
//	rahyab-tun serve                         (run by the app, as the user)
//	rahyab-tun version
//
// "install" copies the helper to /usr/local/lib/rahyab/rahyab-tun, owned by
// root and executable only by the user's group, with the single file
// capability CAP_NET_ADMIN. From then on the app starts it without any
// password prompt.
//
// "serve" reads one tunproto.Config line on stdin, creates the TUN device,
// sets addresses, routes and DNS (systemd-resolved), passes the device's
// file descriptor to the app over fd 3 (a unix socket) and answers with one
// tunproto.Reply line on stdout. It then waits until stdin closes (the app
// disconnected or died), reverts DNS and removes the device. It never sees
// a packet: the app reads and writes the TUN itself.
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/rahyab/rahyab-core/desktop/internal/tunproto"
)

// Version is set at build time (-X main.Version=...).
var Version = "dev"

const (
	deviceName  = "rahyab0"
	installDir  = "/usr/local/lib/rahyab"
	installPath = installDir + "/rahyab-tun"
	// systemDir holds the copy the deb package makes at install time
	// (postinst: "install --system --gid <rahyab group>").
	systemDir   = "/usr/libexec/rahyab"
	systemPath  = systemDir + "/rahyab-tun"
	capNetAdmin = 12
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: rahyab-tun install|uninstall|serve|version")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "install":
		fs := flag.NewFlagSet("install", flag.ExitOnError)
		uid := fs.Int("uid", -1, "user id")
		gid := fs.Int("gid", -1, "group id allowed to run the helper")
		system := fs.Bool("system", false, "package install: "+systemPath+" for the group --gid")
		_ = fs.Parse(os.Args[2:])
		if *system {
			err = install(systemDir, systemPath, 1, *gid)
		} else {
			err = install(installDir, installPath, *uid, *gid)
		}
	case "uninstall":
		err = uninstall()
	case "serve":
		err = serve(os.Stdin, os.Stdout, os.NewFile(3, "fdsock"))
	case "version":
		fmt.Println(Version)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rahyab-tun:", err)
		os.Exit(1)
	}
}

// install copies this executable to path and grants CAP_NET_ADMIN.
func install(dir, path string, uid, gid int) error {
	if os.Geteuid() != 0 {
		return errors.New("install must run as root")
	}
	if uid <= 0 || gid <= 0 {
		return errors.New("--uid and --gid of a regular user are required")
	}
	src, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := path + ".new"
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, data, 0o700); err != nil {
		return err
	}
	// root:<group> 0750 — only that group may run it.
	if err := os.Chown(tmp, 0, gid); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o750); err != nil {
		return err
	}
	if err := unix.Setxattr(tmp, "security.capability", fileCaps(capNetAdmin), 0); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("set file capability: %w", err)
	}
	return os.Rename(tmp, path)
}

// fileCaps encodes a VFS_CAP_REVISION_2 xattr granting caps as permitted
// and effective.
func fileCaps(caps ...uint) []byte {
	const revision2, flagEffective = 0x02000000, 0x000001
	var lo, hi uint32
	for _, c := range caps {
		if c < 32 {
			lo |= 1 << c
		} else {
			hi |= 1 << (c - 32)
		}
	}
	b := make([]byte, 20)
	binary.LittleEndian.PutUint32(b[0:], revision2|flagEffective)
	binary.LittleEndian.PutUint32(b[4:], lo)  // permitted[0]
	binary.LittleEndian.PutUint32(b[8:], 0)   // inheritable[0]
	binary.LittleEndian.PutUint32(b[12:], hi) // permitted[1]
	binary.LittleEndian.PutUint32(b[16:], 0)  // inheritable[1]
	return b
}

func uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall must run as root")
	}
	if err := os.Remove(installPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(installDir) // only if empty
	return nil
}

func reply(w io.Writer, r tunproto.Reply) error {
	r.Version = Version
	b, _ := json.Marshal(r)
	_, err := w.Write(append(b, '\n'))
	return err
}

func serve(in io.Reader, out io.Writer, fdsock *os.File) error {
	br := bufio.NewReader(io.LimitReader(in, 1<<20))
	line, err := br.ReadBytes('\n')
	if err != nil {
		return err
	}
	var cfg tunproto.Config
	if err := json.Unmarshal(line, &cfg); err != nil {
		return reply(out, tunproto.Reply{Error: "bad config: " + err.Error()})
	}
	p, err := cfg.Validate()
	if err != nil {
		return reply(out, tunproto.Reply{Error: err.Error()})
	}
	if err := raiseAmbient(capNetAdmin); err != nil {
		return reply(out, tunproto.Reply{Error: "CAP_NET_ADMIN missing (reinstall the helper): " + err.Error()})
	}
	dev, err := tun.CreateTUN(deviceName, p.MTU)
	if err != nil {
		return reply(out, tunproto.Reply{Error: "create TUN: " + err.Error()})
	}
	name, _ := dev.Name()
	cleanup := func() {
		_ = dev.Close()
	}
	if err := configure(name, p); err != nil {
		cleanup()
		return reply(out, tunproto.Reply{Error: err.Error()})
	}
	var warnings []string
	dnsSet := false
	if err := setDNS(name, p); err != nil {
		warnings = append(warnings, "dns: "+err.Error())
	} else {
		dnsSet = true
	}
	if err := sendFD(fdsock, dev.File()); err != nil {
		cleanup()
		return reply(out, tunproto.Reply{Error: "pass fd: " + err.Error()})
	}
	if err := reply(out, tunproto.Reply{OK: true, Name: name, Warnings: warnings}); err != nil {
		cleanup()
		return err
	}
	// Wait for the app to go away.
	_, _ = io.Copy(io.Discard, br)
	if dnsSet {
		_ = run(nil, tool("resolvectl"), "revert", name)
	}
	cleanup()
	return nil
}

// raiseAmbient makes cap survive exec of ip/resolvectl (which have no file
// capabilities of their own).
func raiseAmbient(c uintptr) error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	if data[0].Permitted&(1<<c) == 0 {
		return errors.New("not permitted")
	}
	data[0].Inheritable |= 1 << c
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return err
	}
	return unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_RAISE, c, 0, 0)
}

// tool finds a system binary in root-owned directories only: the helper is
// privileged, so $PATH (user controlled) must not be used.
func tool(name string) string {
	for _, d := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			if sys, ok := st.Sys().(*unix.Stat_t); !ok || sys.Uid == 0 {
				return p
			}
		}
	}
	return name // fails in exec with a clear error
}

// run executes a tool with an empty environment.
func run(stdin io.Reader, path string, args ...string) error {
	cmd := exec.Command(path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", filepath.Base(path), strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// configure sets the link up with its addresses and routes in one ip batch.
func configure(name string, p tunproto.Parsed) error {
	var b strings.Builder
	fmt.Fprintf(&b, "link set dev %s mtu %d up\n", name, p.MTU)
	// ip infers the family from each address (batch lines take no -4/-6).
	for _, a := range p.Addresses {
		fmt.Fprintf(&b, "addr add %s dev %s\n", a, name)
	}
	for _, r := range p.Routes {
		fmt.Fprintf(&b, "route replace %s dev %s\n", r, name)
	}
	return run(strings.NewReader(b.String()), tool("ip"), "-batch", "-")
}

// setDNS points systemd-resolved at the tunnel's resolvers for all names.
func setDNS(name string, p tunproto.Parsed) error {
	if len(p.DNS) == 0 {
		return nil
	}
	rc := tool("resolvectl")
	if _, err := os.Stat(rc); err != nil {
		return errors.New("systemd-resolved (resolvectl) not found; set DNS 1.1.1.1 manually to avoid DNS leaks")
	}
	args := []string{"dns", name}
	for _, d := range p.DNS {
		args = append(args, d.String())
	}
	if err := run(nil, rc, args...); err != nil {
		return err
	}
	if err := run(nil, rc, "domain", name, "~."); err != nil {
		return err
	}
	_ = run(nil, rc, "default-route", name, "yes") // systemd >= 245
	return nil
}

// sendFD passes f over the unix socket sock (SCM_RIGHTS).
func sendFD(sock, f *os.File) error {
	if sock == nil {
		return errors.New("no fd socket")
	}
	rights := unix.UnixRights(int(f.Fd()))
	return unix.Sendmsg(int(sock.Fd()), []byte{'T'}, rights, nil, 0)
}
