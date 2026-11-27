// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build windows

package desync

import (
	"golang.org/x/sys/windows"
)

func getTTL(fd uintptr, v6 bool) (int, error) {
	if v6 {
		return windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS)
	}
	return windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_TTL)
}

func setTTL(fd uintptr, v6 bool, ttl int) error {
	if v6 {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, ttl)
	}
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_TTL, ttl)
}

func sendOOB(fd uintptr, b []byte) (bool, error) {
	var sent uint32
	buf := windows.WSABuf{Len: uint32(len(b)), Buf: &b[0]}
	err := windows.WSASend(windows.Handle(fd), &buf, 1, &sent, windows.MSG_OOB, nil, nil)
	return true, err
}

const oobSupported = true
