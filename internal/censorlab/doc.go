// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package censorlab is a small, deterministic model of a DPI middlebox that
// runs between two veth links. The lab (scripts/censor-lab.sh) uses it to
// check, in CI and without root, that Rahyab's desync strategies get the
// tunnel handshakes past the kinds of filtering seen in Iran, and that the
// unmodified handshakes are in fact caught (so a passing strategy means
// something).
//
// The censor is a transparent L2 bridge (AF_PACKET on both links). It looks
// at IPv4 TCP/UDP between the client and the server and, depending on the
// Profile, black-holes or resets flows whose TLS / QUIC server name or
// WireGuard handshake matches. It also emulates path length: client packets
// with an IP TTL below ServerHops are inspected but never reach the server,
// which is what low-TTL decoys rely on.
//
// The design follows the censor lab of Shroudly (MIT, see NOTICE); the code
// is independent.
package censorlab
