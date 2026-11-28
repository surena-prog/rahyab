// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/proxy"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/warp"
)

// startServer runs a stock wireguard-go peer with an HTTP server inside its netstack.
func startServer(t *testing.T, clientPub []byte) (pub []byte, port uint16, stop func()) {
	t.Helper()
	priv, pub, _ := warp.NewWireGuardKey()
	tdev, tnet, err := NewNetstack([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tdev, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, "srv: "))
	ipc := fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.9.0.2/32\n",
		hex.EncodeToString(priv), hex.EncodeToString(clientPub))
	if err := dev.IpcSet(ipc); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	cfg, _ := dev.IpcGet()
	var lp int
	for _, line := range splitLines(cfg) {
		if n, _ := fmt.Sscanf(line, "listen_port=%d", &lp); n == 1 {
			break
		}
	}
	ln, err := tnet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "warp=on\n")
	})}
	go srv.Serve(ln)
	return pub, uint16(lp), func() { srv.Close(); dev.Close() }
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

func TestProbeWireGuardAgainstWireguardGo(t *testing.T) {
	cpriv, cpub, _ := warp.NewWireGuardKey()
	spub, port, stop := startServer(t, cpub)
	defer stop()
	prof := &warp.WireGuardProfile{
		PrivateKey:    base64.StdEncoding.EncodeToString(cpriv),
		PeerPublicKey: base64.StdEncoding.EncodeToString(spub),
	}
	ep := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	decoys := &desync.UDPPlan{Fakes: []*desync.UDPFake{{Blob: "quic@www.aparat.com", Repeats: 2}}}
	res := warp.ProbeWireGuard(context.Background(), nil, prof, ep, decoys, 3*time.Second)
	if res.Err != nil {
		t.Fatalf("probe: %v", res.Err)
	}
	t.Logf("handshake RTT %v", res.RTT)
}

func TestWireGuardTunnelWithDecoysAndSOCKS(t *testing.T) {
	cpriv, cpub, _ := warp.NewWireGuardKey()
	spub, port, stop := startServer(t, cpub)
	defer stop()
	prof := &warp.WireGuardProfile{
		PrivateKey:    base64.StdEncoding.EncodeToString(cpriv),
		PeerPublicKey: base64.StdEncoding.EncodeToString(spub),
	}
	tdev, tnet, err := NewNetstack([]netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	decoyCount := 0
	wg, err := StartWireGuard(WireGuardConfig{
		Profile:  prof,
		Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port),
		Device:   tdev,
		Decoys:   &desync.UDPPlan{Fakes: []*desync.UDPFake{{Blob: "rnd@40-90", Repeats: 3}}},
		OnDecoys: func(st desync.UDPStats) { decoyCount += st.Packets },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wg.Close()

	s := &SOCKS5{Up: tnet}
	addr, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d, _ := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: d.(proxy.ContextDialer).DialContext,
	}}
	resp, err := hc.Get("http://10.9.0.1/cdn-cgi/trace")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "warp=on\n" {
		t.Fatalf("body %q", body)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := wg.WaitHandshake(ctx); err != nil {
		t.Fatal(err)
	}
	if decoyCount < 3 {
		t.Fatalf("decoys sent: %d", decoyCount)
	}
}

// The tunnel reuses the source port a probe found working.
func TestNoiseBindPreferredPort(t *testing.T) {
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	want := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	_ = probe.Close()
	b := &NoiseBind{Dialer: nil, Port: want}
	_, got, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got != want {
		t.Fatalf("port %d, want %d", got, want)
	}
	// Taken port: falls back to any.
	b2 := &NoiseBind{Port: want}
	_, got2, err := b2.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if got2 == want || got2 == 0 {
		t.Fatalf("fallback port %d", got2)
	}
}
