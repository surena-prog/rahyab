// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package netid identifies the current network (for per-network strategy
// memory) and the interface that carries the default route (the core binds
// its sockets to it in TUN mode so WARP traffic never loops into the tunnel).
package netid

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Network describes the default route.
type Network struct {
	ID        string `json:"id"`        // stable short hash, "" if offline
	Interface string `json:"interface"` // interface name for netx binding
	Gateway   string `json:"gateway,omitempty"`
}

// Hash builds an ID from parts that change when the user changes networks.
func Hash(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// Current returns the network behind the default route, ignoring interfaces
// whose name is in skip (our own TUN adapter).
// A failing OS API (missing on old builds or under Wine) is an error, never
// a crash of the app.
func Current(skip ...string) (n Network, err error) {
	defer func() {
		if r := recover(); r != nil {
			n, err = Network{}, fmt.Errorf("netid: %v", r)
		}
	}()
	return current(skip)
}
