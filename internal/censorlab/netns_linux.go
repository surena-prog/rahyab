// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package censorlab

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// InNetns runs fn on a thread that has joined the network namespace of
// process pid. Sockets created by fn stay in that namespace.
func InNetns(pid int, fn func() error) error {
	target, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return err
	}
	defer target.Close()
	self, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	defer self.Close()

	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errc <- fmt.Errorf("setns: %w", err)
			return
		}
		ferr := fn()
		if err := unix.Setns(int(self.Fd()), unix.CLONE_NEWNET); err != nil {
			// Leave the thread locked: the runtime discards it when this
			// goroutine exits, so no other goroutine runs in the wrong netns.
			errc <- fmt.Errorf("setns back: %w", err)
			return
		}
		runtime.UnlockOSThread()
		errc <- ferr
	}()
	return <-errc
}

// ethtool legacy "set" commands (linux/ethtool.h).
const (
	siocEthtool      = 0x8946
	ethtoolSTXCSUM   = 0x00000017
	ethtoolSSG       = 0x00000019
	ethtoolSTSO      = 0x0000001f
	ethtoolSGSO      = 0x00000024
	ethtoolSGRO      = 0x0000002c
	ifNameSize       = 16
	ifreqUnionPadded = 24
)

type ethtoolValue struct {
	cmd  uint32
	data uint32
}

type ifreqData struct {
	name [ifNameSize]byte
	data unsafe.Pointer
	_    [ifreqUnionPadded - 8]byte
}

// DisableOffloads turns off checksum offload, TSO/GSO and GRO on a veth so
// the bridge sees wire-sized frames with complete checksums. Run it in the
// namespace that owns the interface.
func DisableOffloads(ifname string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	for _, cmd := range []uint32{ethtoolSTSO, ethtoolSGSO, ethtoolSGRO, ethtoolSSG, ethtoolSTXCSUM} {
		v := ethtoolValue{cmd: cmd}
		var r ifreqData
		copy(r.name[:], ifname)
		r.data = unsafe.Pointer(&v)
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocEthtool, uintptr(unsafe.Pointer(&r))); e != 0 {
			return fmt.Errorf("%s: ethtool %#x: %w", ifname, cmd, e)
		}
	}
	return nil
}
