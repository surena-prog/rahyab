// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build linux

package helperctl

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/rahyab/rahyab-core/desktop/internal/tunproto"
)

// End to end with the installed helper (needs a one-time
// "sudo rahyab-tun install --uid $(id -u) --gid $(id -g)"):
//
//	RAHYAB_TUN_E2E=1 go test ./internal/helperctl -run E2E -v
func TestTUNE2E(t *testing.T) {
	if os.Getenv("RAHYAB_TUN_E2E") == "" {
		t.Skip("set RAHYAB_TUN_E2E=1")
	}
	if !Installed("") {
		t.Fatal("helper not installed")
	}
	cfg := tunproto.Config{
		Addresses: []string{"172.16.0.2/32"},
		Routes:    []string{"198.18.0.0/24"}, // benchmark range: does not disturb the host
		DNS:       []string{"1.1.1.1"},
		MTU:       1280,
	}
	dev, err := Open(context.Background(), "", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("warnings: %v", dev.(*device).Warnings())
	name, _ := dev.Name()
	out, _ := exec.Command("ip", "-4", "route", "show", "dev", name).CombinedOutput()
	if !strings.Contains(string(out), "198.18.0.0/24") {
		t.Fatalf("route missing: %s", out)
	}
	out, _ = exec.Command("ip", "-4", "addr", "show", "dev", name).CombinedOutput()
	if !strings.Contains(string(out), "172.16.0.2/32") || !strings.Contains(string(out), "mtu 1280") && !strings.Contains(string(out), "UP") {
		t.Fatalf("addr/state: %s", out)
	}

	// A UDP datagram to the routed range must come out of our TUN.
	got := make(chan []byte, 1)
	go func() {
		bufs := [][]byte{make([]byte, 65535+10)}
		sizes := make([]int, 1)
		for {
			n, err := dev.Read(bufs, sizes, 10)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				p := bufs[i][10 : 10+sizes[i]]
				if len(p) >= 20 && p[0]>>4 == 4 && p[9] == 17 && net.IP(p[16:20]).Equal(net.IPv4(198, 18, 0, 9)) {
					got <- append([]byte(nil), p...)
					return
				}
			}
		}
	}()
	c, err := net.Dial("udp4", "198.18.0.9:5353")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_, _ = c.Write([]byte("rahyab"))
		select {
		case p := <-got:
			if !strings.HasSuffix(string(p), "rahyab") {
				t.Fatalf("payload %q", p)
			}
			i = 99
		case <-time.After(300 * time.Millisecond):
		}
		if i == 99 {
			break
		}
	}
	c.Close()
	if err := dev.Close(); err != nil {
		t.Logf("close: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("device still exists after Close")
	}
}
