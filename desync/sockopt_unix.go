// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build unix

package desync

import (
	"syscall"
)

func getTTL(fd uintptr, v6 bool) (int, error) {
	if v6 {
		return syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS)
	}
	return syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL)
}

func setTTL(fd uintptr, v6 bool, ttl int) error {
	if v6 {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
	}
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
}

// sendOOB sends b with MSG_OOB: the kernel marks the LAST byte of b as urgent.
// The receiving TCP stack removes that byte from the normal data stream
// (unless the server enabled SO_OOBINLINE), while a middlebox that does not
// implement urgent data sees it in the middle of the ClientHello.
// It returns done=false on EAGAIN so RawConn.Write waits and retries.
func sendOOB(fd uintptr, b []byte) (done bool, err error) {
	err = syscall.Sendto(int(fd), b, syscall.MSG_OOB, nil)
	if err == syscall.EAGAIN {
		return false, nil
	}
	return true, err
}

const oobSupported = true
