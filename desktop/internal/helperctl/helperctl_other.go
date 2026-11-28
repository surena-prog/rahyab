// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build !windows && !linux

package helperctl

import (
	"context"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/rahyab/rahyab-core/desktop/internal/tunproto"
)

func UserSID() (string, error)    { return "", ErrUnsupported }
func Installed(string) bool       { return false }
func Install(string) error        { return ErrUnsupported }
func Uninstall(string) error      { return ErrUnsupported }
func HelperPath() (string, error) { return "", ErrUnsupported }
func Open(context.Context, string, tunproto.Config) (tun.Device, error) {
	return nil, ErrUnsupported
}
