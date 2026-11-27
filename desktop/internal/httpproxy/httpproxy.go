// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package httpproxy is the local HTTP proxy behind the Windows system proxy.
//
// WinINET (Edge, Chrome, most desktop apps) only speaks HTTP proxies, while
// the core exposes SOCKS5. The proxy accepts CONNECT and absolute-URI
// requests on 127.0.0.1 and dials through the core. It also serves the PAC
// file: the system points AutoConfigURL at it, so if Rahyab dies the PAC
// fetch fails and Windows falls back to a direct connection instead of
// leaving the user offline (the reason Shroudly uses PAC too).
package httpproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DialFunc opens an upstream connection (normally through the core's SOCKS5).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Server is a running proxy.
type Server struct {
	Dial DialFunc
	// Bypass lists host patterns that the PAC sends DIRECT (shExpMatch syntax).
	Bypass []string
	Logf   func(string, ...any)

	ln   net.Listener
	srv  *http.Server
	rp   *httputil.ReverseProxy
	mu   sync.Mutex
	open map[net.Conn]struct{}
}

// PortRange is where Listen looks for a free port, so the PAC URL is stable
// across runs in the common case.
var PortRange = [2]int{10880, 10899}

// Listen binds the first free port of PortRange on 127.0.0.1 (or addr if set).
func (s *Server) Listen(addr string) error {
	if s.Logf == nil {
		s.Logf = func(string, ...any) {}
	}
	var err error
	if addr != "" {
		s.ln, err = net.Listen("tcp", addr)
	} else {
		for p := PortRange[0]; p <= PortRange[1]; p++ {
			s.ln, err = net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p))
			if err == nil {
				break
			}
		}
		if err != nil { // all taken: any port
			s.ln, err = net.Listen("tcp", "127.0.0.1:0")
		}
	}
	if err != nil {
		return err
	}
	s.open = map[net.Conn]struct{}{}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           s.Dial,
		MaxIdleConns:          64,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     false, // plain http:// only; TLS is CONNECTed
	}
	s.rp = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL = r.In.URL
			r.Out.Host = r.In.Host
			r.Out.Header.Del("Proxy-Authorization")
			r.Out.Header.Del("Proxy-Connection")
		},
		Transport: tr,
		ErrorLog:  log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.Logf("http proxy: %s: %v", r.Host, err)
			http.Error(w, "Rahyab: "+err.Error(), http.StatusBadGateway)
		},
	}
	s.srv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnState: func(c net.Conn, st http.ConnState) {
			s.mu.Lock()
			defer s.mu.Unlock()
			switch st {
			case http.StateNew:
				s.open[c] = struct{}{}
			case http.StateClosed, http.StateHijacked:
				delete(s.open, c)
			}
		},
	}
	go func() { _ = s.srv.Serve(s.ln) }()
	return nil
}

// Addr is the listening address (host:port).
func (s *Server) Addr() string { return s.ln.Addr().String() }

// PACURL is the URL for AutoConfigURL. The query defeats WinINET's PAC cache
// when the port or bypass list changes.
func (s *Server) PACURL() string {
	return fmt.Sprintf("http://%s/proxy.pac?v=%d", s.Addr(), time.Now().Unix())
}

// Close stops listening and drops all connections, tunnels included.
func (s *Server) Close() error {
	if s.srv == nil {
		return nil
	}
	err := s.srv.Close()
	s.mu.Lock()
	for c := range s.open {
		_ = c.Close()
	}
	s.mu.Unlock()
	return err
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		s.connect(w, r)
	case r.URL.IsAbs():
		if r.URL.Scheme != "http" {
			http.Error(w, "unsupported scheme", http.StatusBadRequest)
			return
		}
		s.rp.ServeHTTP(w, r)
	case r.URL.Path == "/proxy.pac":
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, PAC(s.Addr(), s.Bypass))
	default:
		http.Error(w, "Rahyab local proxy", http.StatusNotFound)
	}
}

func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "443")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	up, err := s.Dial(ctx, "tcp", host)
	cancel()
	if err != nil {
		s.Logf("connect %s: %v", host, err)
		http.Error(w, "Rahyab: "+err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	s.mu.Lock()
	s.open[c] = struct{}{}
	s.open[up] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.open, c)
		delete(s.open, up)
		s.mu.Unlock()
		_ = c.Close()
		_ = up.Close()
	}()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	// Bytes the client sent after the CONNECT head (e.g. an eager ClientHello).
	if n := brw.Reader.Buffered(); n > 0 {
		b, _ := brw.Reader.Peek(n)
		if _, err := up.Write(b); err != nil {
			return
		}
	}
	pipe(c, up)
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.SetReadDeadline(time.Now())
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	// Give the other direction a moment to drain after a half-close.
	t := time.NewTimer(5 * time.Second)
	select {
	case <-done:
	case <-t.C:
	}
	t.Stop()
}

// DefaultBypass keeps local and private destinations off the proxy.
var DefaultBypass = []string{
	"localhost", "*.local", "*.localhost", "127.*", "10.*", "192.168.*",
	"172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.2?.*", "172.30.*", "172.31.*",
	"169.254.*", "[::1]", "::1",
}

// PAC renders the proxy auto-config script. No dnsResolve(): that would leak
// lookups to the (poisoned) network resolver and stall page loads.
func PAC(addr string, bypass []string) string {
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  if (isPlainHostName(host)) return \"DIRECT\";\n")
	for _, p := range append(append([]string{}, DefaultBypass...), bypass...) {
		p = strings.TrimSpace(p)
		if p == "" || strings.ContainsAny(p, "\"\\\n\r") {
			continue
		}
		fmt.Fprintf(&b, "  if (shExpMatch(host, %q)) return \"DIRECT\";\n", p)
	}
	fmt.Fprintf(&b, "  return \"PROXY %s; DIRECT\";\n}\n", addr)
	return b.String()
}

// ErrClosed is returned by Dial after Close.
var ErrClosed = errors.New("proxy closed")
