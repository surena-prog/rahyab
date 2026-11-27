// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package rawengine

import (
	"net/netip"
	"strings"
	"testing"
)

func TestArgsLinux(t *testing.T) {
	tg := Target{Addr: netip.MustParseAddrPort("162.159.198.2:443")}
	a := strings.Join(Args(Config{Bin: "/opt/zapret2/nfq2/nfqws2", LuaDir: "/opt/zapret2/lua"}, tg,
		"--payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld:seqovl=1", "linux"), " ")
	for _, want := range []string{"--qnum=271", "--fwmark=0x40000000", "--lua-init=@/opt/zapret2/lua/zapret-lib.lua",
		"--filter-tcp=443", "--ipset-ip=162.159.198.2", "--lua-desync=multisplit:pos=1,midsld:seqovl=1"} {
		if !strings.Contains(a, want) {
			t.Errorf("missing %q in %s", want, a)
		}
	}
}

func TestArgsWindowsUDP(t *testing.T) {
	tg := Target{Addr: netip.MustParseAddrPort("162.159.198.1:4500"), UDP: true}
	a := strings.Join(Args(Config{Bin: `C:\z\winws2.exe`}, tg, "--lua-desync=fake:blob=fake_default_quic:repeats=6", "windows"), " ")
	if strings.Contains(a, "--qnum") || !strings.Contains(a, "--wf-udp-out=4500") ||
		!strings.Contains(a, "ip.DstAddr==162.159.198.1") || !strings.Contains(a, "--filter-udp=4500") {
		t.Fatal(a)
	}
}

func TestNFTRules(t *testing.T) {
	add, del := NFTRules(Config{}, Target{Addr: netip.MustParseAddrPort("[2606:4700:103::2]:443")})
	joined := ""
	for _, r := range add {
		joined += strings.Join(r, " ") + "\n"
	}
	if !strings.Contains(joined, "ip6 daddr 2606:4700:103::2 tcp dport 443") || !strings.Contains(joined, "queue num 271 bypass") {
		t.Fatal(joined)
	}
	if strings.Join(del, " ") != "delete table inet rahyab" {
		t.Fatal(del)
	}
}
