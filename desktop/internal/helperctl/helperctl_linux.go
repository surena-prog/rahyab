// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package helperctl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/rahyab/rahyab-core/desktop/internal/tunproto"
	"github.com/rahyab/rahyab-core/tunnel"
)

// InstalledPath is where "rahyab-tun install" (run by the app through
// pkexec) puts the helper; SystemPath is the copy the deb package makes for
// the members of the "rahyab" group.
const (
	InstalledPath = "/usr/local/lib/rahyab/rahyab-tun"
	SystemPath    = "/usr/libexec/rahyab/rahyab-tun"
)

// usable returns the first helper this user may run that carries the
// capability ("" if none). The package copy needs membership of the rahyab
// group, effective from the next login; until then the app offers its own
// one-time install.
func usable() string {
	for _, p := range []string{SystemPath, InstalledPath} {
		if unix.Access(p, unix.X_OK) != nil {
			continue
		}
		if sz, err := unix.Getxattr(p, "security.capability", nil); err == nil && sz > 0 {
			return p
		}
	}
	return ""
}

// UserSID identifies the user; on Linux it is the numeric uid.
func UserSID() (string, error) { return strconv.Itoa(os.Getuid()), nil }

// HelperPath finds the helper shipped with the app: next to the executable
// (tarball, AppImage's usr/bin) or in ../lib/rahyab (deb: /usr/lib/rahyab).
func HelperPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(exe)
	for _, p := range []string{
		filepath.Join(dir, helperExe),
		filepath.Join(dir, "..", "lib", "rahyab", helperExe),
	} {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found next to the app", helperExe)
}

// Installed reports whether the helper is installed with its capability and
// this user may run it.
func Installed(string) bool { return usable() != "" }

// pkexec runs the helper as root after the desktop's password dialog.
func pkexec(args ...string) error {
	pk, err := exec.LookPath("pkexec")
	if err != nil {
		return errors.New("pkexec (polkit) is required to install the TUN helper")
	}
	cmd := exec.Command(pk, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		// 126: dialog dismissed, 127: not authorised.
		if errors.As(err, &ee) && (ee.ExitCode() == 126 || ee.ExitCode() == 127) {
			return ErrCancelled
		}
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// Install copies the helper into place with CAP_NET_ADMIN (one password
// prompt). The shipped binary is first copied to a private temporary file:
// root cannot read an AppImage's FUSE mount.
func Install(string) error {
	src, err := HelperPath()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmpDir, err := os.MkdirTemp(cacheDir(), "rahyab-tun-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	tmp := filepath.Join(tmpDir, helperExe)
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(tmpDir, 0o755); err != nil { // root (pkexec) must reach it
		return err
	}
	return pkexec(tmp, "install", "--uid", strconv.Itoa(os.Getuid()), "--gid", strconv.Itoa(os.Getgid()))
}

func cacheDir() string {
	if d, err := os.UserCacheDir(); err == nil && os.MkdirAll(d, 0o700) == nil {
		return d
	}
	return os.TempDir()
}

// Uninstall removes the installed helper (one password prompt).
func Uninstall(string) error {
	if _, err := os.Stat(InstalledPath); err != nil {
		return nil
	}
	return pkexec(InstalledPath, "uninstall")
}

// Open starts the helper, sends cfg and returns the TUN it created. Closing
// the device stops the helper, which reverts DNS and removes the adapter.
func Open(ctx context.Context, _ string, cfg tunproto.Config) (tun.Device, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	mine := os.NewFile(uintptr(fds[0]), "fdsock")
	theirs := os.NewFile(uintptr(fds[1]), "fdsock-helper")
	defer mine.Close()

	path := usable()
	if path == "" {
		_ = theirs.Close()
		return nil, errors.New("helper-not-installed")
	}
	cmd := exec.Command(path, "serve")
	cmd.ExtraFiles = []*os.File{theirs} // fd 3
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		theirs.Close()
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		theirs.Close()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		theirs.Close()
		return nil, err
	}
	theirs.Close()
	fail := func(err error) (tun.Device, error) {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	line, _ := json.Marshal(cfg)
	if _, err := stdin.Write(append(line, '\n')); err != nil {
		return fail(err)
	}

	type result struct {
		r   tunproto.Reply
		err error
	}
	done := make(chan result, 1)
	go func() {
		b, err := bufio.NewReader(io.LimitReader(stdout, 1<<16)).ReadBytes('\n')
		var r tunproto.Reply
		if err == nil {
			err = json.Unmarshal(b, &r)
		}
		done <- result{r, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		return fail(ctx.Err())
	case <-time.After(30 * time.Second):
		return fail(errors.New("TUN helper did not answer"))
	}
	if res.err != nil {
		return fail(fmt.Errorf("TUN helper: %w", res.err))
	}
	if !res.r.OK {
		return fail(fmt.Errorf("TUN helper: %s", res.r.Error))
	}
	fd, err := recvFD(mine)
	if err != nil {
		return fail(fmt.Errorf("TUN helper: %w", err))
	}
	// Unmonitored: the monitored constructor would set the MTU, which needs
	// CAP_NET_ADMIN (the helper already did).
	dev, err := tunnel.TUNFromFD(fd, cfg.MTU)
	if err != nil {
		_ = unix.Close(fd)
		return fail(err)
	}
	return &device{Device: dev, stdin: stdin, cmd: cmd, Reply: res.r}, nil
}

func recvFD(sock *os.File) (int, error) {
	buf := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	_, oobn, _, _, err := unix.Recvmsg(int(sock.Fd()), buf, oob, unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return -1, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(msgs) != 1 {
		return -1, errors.New("no file descriptor received")
	}
	fds, err := unix.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return -1, errors.New("no file descriptor received")
	}
	return fds[0], nil
}

// device keeps the helper alive as long as the TUN is in use.
type device struct {
	tun.Device
	stdin io.WriteCloser
	cmd   *exec.Cmd
	once  sync.Once
	// Reply is the helper's answer (warnings, adapter name).
	Reply tunproto.Reply
}

func (d *device) Close() error {
	var err error
	d.once.Do(func() {
		err = d.Device.Close()
		_ = d.stdin.Close() // helper reverts DNS and exits
		waited := make(chan struct{})
		go func() { _ = d.cmd.Wait(); close(waited) }()
		select {
		case <-waited:
		case <-time.After(5 * time.Second):
			_ = d.cmd.Process.Kill()
		}
	})
	return err
}

// Warnings returns non-fatal problems reported by the helper.
func (d *device) Warnings() []string { return d.Reply.Warnings }
