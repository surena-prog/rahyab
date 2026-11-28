// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package main

import "github.com/godbus/dbus/v5"

// instanceRunning reports whether another Rahyab instance owns the Wails
// single-instance D-Bus name ("<UniqueID>.SingleInstance").
func instanceRunning() bool {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return true // cannot tell: let Wails decide
	}
	defer conn.Close()
	var has bool
	err = conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, instanceID+".SingleInstance").Store(&has)
	return err != nil || has
}
