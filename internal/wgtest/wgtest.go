// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package wgtest runs a stock wireguard-go peer with an HTTP "trace" server
// inside its network stack, for end-to-end tests without Internet access.
package wgtest

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/rahyab/rahyab-core/tunnel"
	"github.com/rahyab/rahyab-core/warp"
)

// Server is a running test peer. Server side is 10.9.0.1, client 10.9.0.2.
type Server struct {
	Endpoint netip.AddrPort
	Profile  *warp.WireGuardProfile // client profile that works with this server
	TraceURL string
	dev      *device.Device
	srv      *http.Server
}

// Start starts a server.
func Start() (*Server, error) {
	cpriv, cpub, _ := warp.NewWireGuardKey()
	spriv, spub, _ := warp.NewWireGuardKey()
	tdev, tnet, err := tunnel.NewNetstack([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1280)
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(tdev, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	ipc := fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.9.0.2/32\n",
		hex.EncodeToString(spriv), hex.EncodeToString(cpub))
	if err := dev.IpcSet(ipc); err != nil {
		return nil, err
	}
	if err := dev.Up(); err != nil {
		return nil, err
	}
	cfg, _ := dev.IpcGet()
	var lp int
	for _, line := range strings.Split(cfg, "\n") {
		if n, _ := fmt.Sscanf(line, "listen_port=%d", &lp); n == 1 {
			break
		}
	}
	ln, err := tnet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		dev.Close()
		return nil, err
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "fl=1\nip=104.28.0.1\ncolo=TST\nwarp=on\n")
	})}
	go srv.Serve(ln)
	return &Server{
		Endpoint: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(lp)),
		Profile: &warp.WireGuardProfile{
			DeviceID:      "test",
			PrivateKey:    base64.StdEncoding.EncodeToString(cpriv),
			PeerPublicKey: base64.StdEncoding.EncodeToString(spub),
			AddrV4:        "10.9.0.2",
		},
		TraceURL: "http://10.9.0.1/cdn-cgi/trace",
		dev:      dev, srv: srv,
	}, nil
}

// Close stops the server.
func (s *Server) Close() { s.srv.Close(); s.dev.Close() }
