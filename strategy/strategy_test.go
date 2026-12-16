// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package strategy

import (
	"strings"
	"testing"

	"github.com/rahyab/rahyab-core/warp"
)

func TestBuiltInCatalogParses(t *testing.T) {
	list := BuiltIn()
	if len(list) < 25 {
		t.Fatalf("only %d strategies", len(list))
	}
	for _, s := range list {
		if err := s.Validate(); err != nil {
			t.Error(err)
		}
	}
}

func TestParseLineSteps(t *testing.T) {
	s, err := ParseLine("x | X | h2 | tlsrec:pos=sniext+1 split:pos=1,midsld delay:ms=2-4 oob:pos=host:byte=0x41 | ir")
	if err != nil {
		t.Fatal(err)
	}
	if s.Transport != warp.MasqueH2 || len(s.TCP.TLSRec) != 1 || len(s.TCP.Split) != 2 || s.TCP.OOB.Byte != 'A' {
		t.Fatalf("%+v", s.TCP)
	}
	if s.TCP.Delay.Max.Milliseconds() != 4 {
		t.Fatalf("delay %+v", s.TCP.Delay)
	}
	r := s.Requires()
	if !r.OOB || r.TCPTTL || r.Root {
		t.Fatalf("req %+v", r)
	}
}

func TestParseLineRejectsMalformedInput(t *testing.T) {
	for _, line := range []string{
		"x | X | h2 | split:po=1 |",
		"x | X | h2 | split:pos |",
		"x | X | h2 | split:pos=1:pos=2 |",
		"x | X | h2 | fake:blob=stun:repeats=2:repats=4 |",
		"x | X | h2 | tlsrec:rnd=10-20:pos=sniext+1 |",
		"x | X | wg | fake:blob=rnd@10:gap=1-2ms |",
		"x | X | wg | settle:ms=999999999999999999999999 |",
		"x | X | h2 | delay:ms=10-2 |",
		"x | X | h2 | split:pos=1 | extra | column",
	} {
		t.Run(line, func(t *testing.T) {
			if _, err := ParseLine(line); err == nil {
				t.Fatalf("ParseLine(%q) unexpectedly succeeded", line)
			}
		})
	}
}

func TestTransportMismatch(t *testing.T) {
	if _, err := ParseLine("x | X | wg | split:pos=1 |"); err == nil {
		t.Fatal("TCP step on wireguard must fail")
	}
	if _, err := ParseLine("x | X | h2 | fake:blob=stun |"); err == nil {
		t.Fatal("UDP decoy on h2 must fail")
	}
	if _, err := ParseLine("x | X | h3 | fake:blob=nonexistent |"); err == nil {
		t.Fatal("unknown blob must fail")
	}
}

func TestZapretImport(t *testing.T) {
	s, err := ParseLine("z | Z | h3 | --payload=quic_initial --lua-desync=fake:blob=quic_google:repeats=6:ip_ttl=4:ip6_ttl=4 |")
	if err != nil {
		t.Fatal(err)
	}
	if s.Raw != "" || len(s.UDP.Fakes) != 1 || s.UDP.Fakes[0].TTL != 4 || s.UDP.Fakes[0].Repeats != 6 {
		t.Fatalf("raw=%q udp=%+v", s.Raw, s.UDP)
	}
	s, err = ParseLine("z | Z | h2 | --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld |")
	if err != nil || s.Raw != "" || len(s.TCP.Split) != 2 {
		t.Fatalf("%v %+v", err, s)
	}
	// untranslatable -> whole profile kept for the root engine, nothing applied on sockets
	s, err = ParseLine("z | Z | h2 | --lua-desync=multisplit:pos=1 --lua-desync=fake:blob=fake_default_tls:tcp_md5 |")
	if err != nil || s.Raw == "" || !s.TCP.Empty() || !s.HasTag("root") {
		t.Fatalf("%v raw=%q tcp=%+v", err, s.Raw, s.TCP)
	}
	if !strings.Contains(s.ZapretArgs(), "tcp_md5") {
		t.Fatal("raw args lost")
	}
}

func TestSelectByCaps(t *testing.T) {
	all := BuiltIn()
	none, skipped := Select(all, Filter{})
	for _, s := range none {
		if r := s.Requires(); r.Root || r.OOB || r.TCPTTL || r.UDPTTL {
			t.Errorf("%s selected without capability", s.ID)
		}
	}
	if skipped["h2-oob"] == "" || skipped["h2-raw-seqovl"] == "" {
		t.Fatalf("skipped %v", skipped)
	}
	full, _ := Select(all, Filter{Caps: Capabilities{TCPTTL: true, UDPTTL: true, OOB: true, Root: true, RawEngine: true}})
	if len(full) != len(all) {
		t.Fatalf("%d of %d", len(full), len(all))
	}
	wg, _ := Select(all, Filter{Transports: []string{"wireguard"}, SkipPlain: true})
	for _, s := range wg {
		if s.Transport != warp.WireGuard || s.Plain() {
			t.Errorf("filter failed for %s", s.ID)
		}
	}
}
