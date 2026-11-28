// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build windows

package sysproxy

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WinINET per-connection options. Using InternetSetOption (rather than
// writing the registry) also updates DefaultConnectionSettings, notifies
// running apps, and is what the Settings app itself does.
const (
	optPerConnection   = 75 // INTERNET_OPTION_PER_CONNECTION_OPTION
	optSettingsChanged = 39 // INTERNET_OPTION_SETTINGS_CHANGED
	optRefresh         = 37 // INTERNET_OPTION_REFRESH

	perConnFlags   = 1 // INTERNET_PER_CONN_FLAGS
	perConnServer  = 2 // INTERNET_PER_CONN_PROXY_SERVER
	perConnBypass  = 3 // INTERNET_PER_CONN_PROXY_BYPASS
	perConnAutoURL = 4 // INTERNET_PER_CONN_AUTOCONFIG_URL
)

var (
	wininet                 = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption   = wininet.NewProc("InternetSetOptionW")
	procInternetQueryOption = wininet.NewProc("InternetQueryOptionW")
)

// perConnOption mirrors INTERNET_PER_CONN_OPTIONW on 64-bit Windows: a DWORD
// and a union of DWORD / LPWSTR / FILETIME (8 bytes at offset 8), 16 bytes.
// No trailing padding field: Go pads a struct that ends in a zero-size
// array, which made the array stride 24 and WinINET reject every call with
// "Invalid parameter".
type perConnOption struct {
	Option uint32
	Value  uintptr
}

// Compile-time layout checks (a negative constant does not convert to uint).
const (
	_ = uint(16 - unsafe.Sizeof(perConnOption{}))
	_ = uint(unsafe.Sizeof(perConnOption{}) - 16)
	_ = uint(8 - unsafe.Offsetof(perConnOption{}.Value))
	_ = uint(32 - unsafe.Sizeof(perConnList{}))
	_ = uint(unsafe.Sizeof(perConnList{}) - 32)
)

// perConnList mirrors INTERNET_PER_CONN_OPTION_LISTW.
type perConnList struct {
	Size        uint32
	Connection  *uint16 // nil = LAN
	OptionCount uint32
	OptionError uint32
	Options     *perConnOption
}

type winBackend struct{}

func platform() backend { return winBackend{} }

func (winBackend) Get() (Settings, error) {
	opts := []perConnOption{{Option: perConnFlags}, {Option: perConnServer}, {Option: perConnBypass}, {Option: perConnAutoURL}}
	list := perConnList{OptionCount: uint32(len(opts)), Options: &opts[0]}
	list.Size = uint32(unsafe.Sizeof(list))
	size := list.Size
	r, _, err := procInternetQueryOption.Call(0, optPerConnection, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	runtime.KeepAlive(opts)
	if r == 0 {
		return Settings{}, fmt.Errorf("InternetQueryOption: %w", err)
	}
	s := Settings{Flags: uint32(opts[0].Value)}
	s.ProxyServer = takeString(&opts[1])
	s.ProxyBypass = takeString(&opts[2])
	s.AutoConfigURL = takeString(&opts[3])
	return s, nil
}

// takeString copies and frees a string allocated by WinINET.
func takeString(o *perConnOption) string {
	if o.Value == 0 {
		return ""
	}
	// Reinterpret the union's storage as the LPWSTR it holds.
	s := windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&o.Value)))
	_, _ = windows.LocalFree(windows.Handle(o.Value)) // GlobalFree == LocalFree for GMEM_FIXED
	return s
}

func (winBackend) Set(s Settings) error {
	ptr := func(v string) (*uint16, uintptr) {
		if v == "" {
			return nil, 0
		}
		p, _ := windows.UTF16PtrFromString(v)
		return p, uintptr(unsafe.Pointer(p))
	}
	srv, srvP := ptr(s.ProxyServer)
	byp, bypP := ptr(s.ProxyBypass)
	pac, pacP := ptr(s.AutoConfigURL)
	flags := s.Flags
	if flags == 0 {
		flags = TypeDirect
	}
	opts := []perConnOption{
		{Option: perConnFlags, Value: uintptr(flags)},
		{Option: perConnServer, Value: srvP},
		{Option: perConnBypass, Value: bypP},
		{Option: perConnAutoURL, Value: pacP},
	}
	list := perConnList{OptionCount: uint32(len(opts)), Options: &opts[0]}
	list.Size = uint32(unsafe.Sizeof(list))
	r, _, err := procInternetSetOption.Call(0, optPerConnection, uintptr(unsafe.Pointer(&list)), uintptr(list.Size))
	runtime.KeepAlive(srv)
	runtime.KeepAlive(byp)
	runtime.KeepAlive(pac)
	runtime.KeepAlive(opts)
	if r == 0 {
		return fmt.Errorf("InternetSetOption: %w", err)
	}
	_, _, _ = procInternetSetOption.Call(0, optSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, optRefresh, 0, 0)
	return nil
}
