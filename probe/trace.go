// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package probe verifies that a tunnel really carries traffic through WARP,
// and keeps per-network statistics of strategies.
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// DialFunc opens a connection through the tunnel under test.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// TraceURL answers with key=value lines including warp=on|plus|off.
var TraceURL = "https://www.cloudflare.com/cdn-cgi/trace"

// Trace is the parsed answer.
type Trace struct {
	Warp    string // "on", "plus" or "off"
	IP      string
	Colo    string
	Loc     string
	Latency time.Duration
}

// OK reports whether traffic went through WARP.
func (t Trace) OK() bool { return t.Warp == "on" || t.Warp == "plus" }

// CheckTrace fetches the trace page through dial. A response with warp=off
// means the request left without WARP and is reported as an error.
func CheckTrace(ctx context.Context, dial DialFunc, timeout time.Duration) (Trace, error) {
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tr := &http.Transport{
		DialContext:       dial,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, TraceURL, nil)
	if err != nil {
		return Trace{}, err
	}
	start := time.Now()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return Trace{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Trace{}, fmt.Errorf("trace: HTTP %d", resp.StatusCode)
	}
	t := ParseTrace(io.LimitReader(resp.Body, 8192))
	t.Latency = time.Since(start)
	if !t.OK() {
		return t, fmt.Errorf("trace: warp=%q (traffic is not going through WARP)", t.Warp)
	}
	return t, nil
}

// ParseTrace parses the cdn-cgi/trace body.
func ParseTrace(r io.Reader) Trace {
	var t Trace
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		switch k {
		case "warp":
			t.Warp = v
		case "ip":
			t.IP = v
		case "colo":
			t.Colo = v
		case "loc":
			t.Loc = v
		}
	}
	return t
}
