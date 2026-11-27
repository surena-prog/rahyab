// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build tools

// Package tools pins build-time dependencies in go.mod so `go mod tidy` keeps them
// and CI installs exactly these versions (gomobile/gobind need golang.org/x/mobile/bind
// to be resolvable from this module).
package tools

import (
	_ "golang.org/x/mobile/bind"
	_ "golang.org/x/mobile/cmd/gobind"
	_ "golang.org/x/mobile/cmd/gomobile"
)
