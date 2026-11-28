// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunnel

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/netx"
	"github.com/rahyab/rahyab-core/warp"
)

// WireGuardConfig configures a WARP WireGuard tunnel.
type WireGuardConfig struct {
	Profile   *warp.WireGuardProfile
	Endpoint  netip.AddrPort
	Device    tun.Device
	Dialer    *netx.Dialer
	Decoys    *desync.UDPPlan
	KeepAlive int  // seconds, default 25
	Verbose   bool // wireguard-go verbose logs
	Logf      func(format string, args ...any)
	OnDecoys  func(desync.UDPStats)
	LocalPort uint16 // preferred UDP source port (0 = any)
}

// WireGuard is a running wireguard-go device.
type WireGuard struct {
	dev  *device.Device
	bind *NoiseBind
	peer string
}

func b64hex(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("bad key")
	}
	return hex.EncodeToString(b), nil
}

// StartWireGuard brings the device up. The handshake happens asynchronously;
// use WaitHandshake to know when the tunnel works.
func StartWireGuard(cfg WireGuardConfig) (*WireGuard, error) {
	if cfg.Profile == nil || cfg.Device == nil || !cfg.Endpoint.IsValid() {
		return nil, errors.New("tunnel: profile, device and endpoint are required")
	}
	priv, err := b64hex(cfg.Profile.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	peer, err := b64hex(cfg.Profile.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("peer key: %w", err)
	}
	if cfg.KeepAlive == 0 {
		cfg.KeepAlive = 25
	}
	if cfg.Dialer == nil {
		cfg.Dialer = &netx.Dialer{}
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: logf}
	if cfg.Verbose {
		logger.Verbosef = logf
	}
	bind := &NoiseBind{Dialer: cfg.Dialer, Decoys: cfg.Decoys, Reserved: cfg.Profile.Reserved, OnDecoys: cfg.OnDecoys, Port: cfg.LocalPort}
	dev := device.NewDevice(cfg.Device, bind, logger)
	ipc := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=%d\n",
		priv, peer, cfg.Endpoint, cfg.KeepAlive)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	return &WireGuard{dev: dev, bind: bind, peer: peer}, nil
}

// SetEndpoint switches the peer endpoint without restarting the device.
func (w *WireGuard) SetEndpoint(ep netip.AddrPort) error {
	return w.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", w.peer, ep))
}

// peerInfo reads the peer's handshake time and byte counters.
func (w *WireGuard) peerInfo() (hs time.Time, rx, tx uint64) {
	s, err := w.dev.IpcGet()
	if err != nil {
		return
	}
	var sec, nsec int64
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			rx, _ = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			tx, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	if sec != 0 {
		hs = time.Unix(sec, nsec)
	}
	return
}

// LastHandshake returns the time of the last completed handshake.
func (w *WireGuard) LastHandshake() time.Time {
	hs, _, _ := w.peerInfo()
	return hs
}

// Stats returns the bytes received and sent through the tunnel (including
// WireGuard overhead).
func (w *WireGuard) Stats() (rx, tx uint64) {
	_, rx, tx = w.peerInfo()
	return
}

// WaitHandshake blocks until a handshake completed or ctx expires.
func (w *WireGuard) WaitHandshake(ctx context.Context) error {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		if !w.LastHandshake().IsZero() {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wireguard: no handshake: %w", ctx.Err())
		case <-t.C:
		}
	}
}

// Close stops the device (and closes its TUN).
func (w *WireGuard) Close() { w.dev.Close() }
