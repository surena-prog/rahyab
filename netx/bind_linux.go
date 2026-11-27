//go:build linux

package netx

import "syscall"

func bindToDevice(fd uintptr, _ string, iface string) error {
	return syscall.BindToDevice(int(fd), iface)
}
