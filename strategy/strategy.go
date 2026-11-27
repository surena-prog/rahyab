// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package strategy defines a connection strategy (transport + desync plan),
// a compact text format for strategy lists, translation from/to zapret2
// profile arguments, and the built-in candidate catalog.
//
// Text format, one strategy per line:
//
//	id | name | transport | steps | tags
//
// transport: masque-h3 (h3), masque-h2 (h2), wireguard (wg)
// steps (whitespace separated, "-" for none):
//
//	split:pos=1,midsld                    TCP segments at markers
//	disorder:pos=1,midsld[:ttl=1]         segments, first one with low TTL
//	tlsrec:pos=sniext+1 | tlsrec:rnd=10-30  TLS record fragmentation
//	chunk:len=10-30                       random TCP segment sizes
//	delay:ms=5-15                         pause between segments
//	oob:pos=midsld[:byte=0]               urgent byte at marker
//	fake:blob=<blob>:repeats=N[:ttl=N][:gap=Nms]   UDP decoys before handshake
//	settle:ms=N                           pause after decoys
//	--lua-desync=... --payload=...        zapret2 arguments: translated when
//	                                      possible, else the strategy needs the
//	                                      root engine (rawengine)
//
// tags: comma separated (ir, mobile, fixed, control, root, ...).
package strategy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/warp"
)

// Strategy is one candidate way to connect.
type Strategy struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Transport warp.Transport  `json:"transport"`
	TCP       *desync.TCPPlan `json:"tcp,omitempty"`
	UDP       *desync.UDPPlan `json:"udp,omitempty"`
	// Raw holds zapret2 nfqws2/winws2 profile arguments. A strategy with Raw
	// set runs the root engine for the tunnel endpoint; TCP/UDP plans may
	// still be combined with it.
	Raw    string   `json:"raw,omitempty"`
	Tags   []string `json:"tags,omitempty"`
	Custom bool     `json:"custom,omitempty"`
	Steps  string   `json:"steps,omitempty"` // original steps text
}

// Requirements of a strategy on the device.
type Requirements struct {
	TCPTTL bool `json:"tcp_ttl,omitempty"`
	UDPTTL bool `json:"udp_ttl,omitempty"`
	OOB    bool `json:"oob,omitempty"`
	Root   bool `json:"root,omitempty"`
}

// Requires computes what the device must support.
func (s *Strategy) Requires() Requirements {
	return Requirements{
		TCPTTL: s.TCP.NeedsTTL(),
		UDPTTL: s.UDP.NeedsTTL(),
		OOB:    s.TCP.NeedsOOB(),
		Root:   s.Raw != "",
	}
}

// Capabilities of the device (see package caps).
type Capabilities struct {
	TCPTTL       bool   `json:"tcp_ttl"`
	UDPTTL       bool   `json:"udp_ttl"`
	OOB          bool   `json:"oob"`
	Root         bool   `json:"root"`
	RawEngine    bool   `json:"raw_engine"`     // zapret2 binary available and usable
	RawEngineBin string `json:"raw_engine_bin"` // path
}

// Supported reports whether the strategy can run here, and why not.
func (s *Strategy) Supported(c Capabilities) (bool, string) {
	r := s.Requires()
	switch {
	case r.Root && !(c.Root && c.RawEngine):
		return false, "needs root/admin and the zapret2 engine"
	case r.TCPTTL && !c.TCPTTL:
		return false, "device cannot change the TCP TTL"
	case r.UDPTTL && !c.UDPTTL:
		return false, "device cannot change the UDP TTL"
	case r.OOB && !c.OOB:
		return false, "device cannot send TCP urgent data"
	}
	return true, ""
}

// Plain reports whether the strategy applies no desync at all.
func (s *Strategy) Plain() bool { return s.TCP.Empty() && s.UDP.Empty() && s.Raw == "" }

// HasTag reports whether the strategy has tag t.
func (s *Strategy) HasTag(t string) bool {
	for _, x := range s.Tags {
		if x == t {
			return true
		}
	}
	return false
}

// Validate checks consistency between transport and plans.
func (s *Strategy) Validate() error {
	if s.ID == "" {
		return fmt.Errorf("strategy without id")
	}
	switch s.Transport {
	case warp.MasqueH3, warp.WireGuard:
		if !s.TCP.Empty() {
			return fmt.Errorf("%s: TCP steps on a UDP transport", s.ID)
		}
	case warp.MasqueH2:
		if !s.UDP.Empty() {
			return fmt.Errorf("%s: UDP decoys on a TCP transport", s.ID)
		}
	default:
		return fmt.Errorf("%s: unknown transport %q", s.ID, s.Transport)
	}
	if err := s.TCP.Validate(); err != nil {
		return fmt.Errorf("%s: %w", s.ID, err)
	}
	if err := s.UDP.Validate(); err != nil {
		return fmt.Errorf("%s: %w", s.ID, err)
	}
	return nil
}

// String renders the strategy in the text format.
func (s *Strategy) String() string {
	steps := s.Steps
	if steps == "" {
		steps = "-"
	}
	return strings.Join([]string{s.ID, s.Name, string(s.Transport), steps, strings.Join(s.Tags, ",")}, " | ")
}

// MarshalList / UnmarshalList help the mobile JSON API.
func MarshalList(list []*Strategy) (string, error) {
	b, err := json.Marshal(list)
	return string(b), err
}
