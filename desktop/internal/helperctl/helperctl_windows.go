// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build windows

package helperctl

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"golang.zx2c4.com/wireguard/tun"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/rahyab/rahyab-core/desktop/internal/tunproto"
)

// UserSID is the SID of the user running the app.
func UserSID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// HelperPath is the helper next to the running executable.
func HelperPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	p := filepath.Join(filepath.Dir(exe), HelperExe)
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("%s not found next to the app", HelperExe)
	}
	return p, nil
}

func hidden(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c
}

// Installed reports whether the helper task exists for sid.
func Installed(sid string) bool {
	return hidden("schtasks.exe", "/Query", "/TN", tunproto.TaskName(sid)).Run() == nil
}

// Install runs "rahyab-tun.exe install" elevated: the one UAC prompt.
func Install(sid string) error { return runElevated("install", sid) }

// Uninstall removes the task (one more UAC prompt).
func Uninstall(sid string) error { return runElevated("uninstall", sid) }

func runElevated(verb, sid string) error {
	helper, err := HelperPath()
	if err != nil {
		return err
	}
	code, err := shellExecuteWait("runas", helper, verb+" --sid "+sid)
	if err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return ErrCancelled
		}
		return err
	}
	if code != 0 {
		return fmt.Errorf("helper %s failed (exit code %d)", verb, code)
	}
	return nil
}

// Open starts the helper, sends cfg and returns the packet device. Closing
// the device makes the helper remove the adapter and exit.
func Open(ctx context.Context, sid string, cfg tunproto.Config) (tun.Device, error) {
	if !tunproto.ValidSID(sid) {
		return nil, errors.New("invalid user SID")
	}
	pipe := tunproto.PipeName(sid)
	var conn net.Conn
	var err error
	deadline := time.Now().Add(20 * time.Second)
	nextRun := time.Time{}
	for {
		dctx, cancel := context.WithTimeout(ctx, time.Second)
		conn, err = winio.DialPipeContext(dctx, pipe)
		cancel()
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("TUN helper did not start: %w", err)
		}
		// (Re)start the task; an instance that is still shutting down makes
		// Task Scheduler ignore the request, so retry every few seconds.
		if time.Now().After(nextRun) {
			if out, rerr := hidden("schtasks.exe", "/Run", "/TN", tunproto.TaskName(sid)).CombinedOutput(); rerr != nil {
				return nil, fmt.Errorf("start TUN helper: %v: %s", rerr, out)
			}
			nextRun = time.Now().Add(4 * time.Second)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := tunproto.WriteJSONLine(conn, cfg); err != nil {
		conn.Close()
		return nil, err
	}
	r := bufio.NewReaderSize(conn, 256<<10)
	var rep tunproto.Reply
	if err := tunproto.ReadJSONLine(r, &rep); err != nil {
		conn.Close()
		return nil, fmt.Errorf("TUN helper: %w", err)
	}
	if !rep.OK {
		conn.Close()
		return nil, fmt.Errorf("TUN helper: %s", rep.Error)
	}
	_ = conn.SetDeadline(time.Time{})
	return tunproto.NewDevice(conn, r, cfg.MTU, rep.Name), nil
}

// shellExecuteInfo mirrors SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         windows.Handle
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     windows.Handle
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    windows.Handle
	dwHotKey     uint32
	hIcon        windows.Handle
	hProcess     windows.Handle
}

// SHELLEXECUTEINFOW is 112 bytes on 64-bit Windows (compile-time check).
const (
	_ = uint(112 - unsafe.Sizeof(shellExecuteInfo{}))
	_ = uint(unsafe.Sizeof(shellExecuteInfo{}) - 112)
	_ = uint(104 - unsafe.Offsetof(shellExecuteInfo{}.hProcess))
)

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	seeMaskFlagNoUI       = 0x00000400
)

var procShellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// shellExecuteWait runs file with verb (e.g. "runas" for UAC) and waits.
func shellExecuteWait(verb, file, params string) (uint32, error) {
	v, _ := windows.UTF16PtrFromString(verb)
	f, _ := windows.UTF16PtrFromString(file)
	p, _ := windows.UTF16PtrFromString(params)
	d, _ := windows.UTF16PtrFromString(filepath.Dir(file))
	info := shellExecuteInfo{
		fMask:        seeMaskNoCloseProcess | seeMaskNoAsync,
		lpVerb:       v,
		lpFile:       f,
		lpParameters: p,
		lpDirectory:  d,
		nShow:        windows.SW_HIDE,
	}
	info.cbSize = uint32(unsafe.Sizeof(info))
	r, _, err := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return 0, err
	}
	if info.hProcess == 0 {
		return 0, errors.New("no process handle")
	}
	defer windows.CloseHandle(info.hProcess)
	if _, err := windows.WaitForSingleObject(info.hProcess, 5*60*1000); err != nil {
		return 0, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.hProcess, &code); err != nil {
		return 0, err
	}
	return code, nil
}
