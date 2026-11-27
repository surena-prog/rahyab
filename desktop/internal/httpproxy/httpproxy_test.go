// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package httpproxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func direct(t *testing.T) (DialFunc, *atomic.Int32) {
	var n atomic.Int32
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		n.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}, &n
}

func TestHTTPForwardAndPAC(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Connection") != "" {
			t.Error("hop-by-hop header leaked")
		}
		_, _ = io.WriteString(w, "hello "+r.URL.Path)
	}))
	defer origin.Close()
	dial, n := direct(t)
	s := &Server{Dial: dial, Bypass: []string{"*.ir"}}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pu, _ := url.Parse("http://" + s.Addr())
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	req, _ := http.NewRequest("GET", origin.URL+"/x", nil)
	req.Header.Set("Proxy-Connection", "keep-alive")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hello /x" || n.Load() == 0 {
		t.Fatalf("got %q dials=%d", b, n.Load())
	}

	resp, err = http.Get("http://" + s.Addr() + "/proxy.pac")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	pac := string(b)
	for _, want := range []string{"FindProxyForURL", "PROXY " + s.Addr() + "; DIRECT", "\"*.ir\"", "isPlainHostName"} {
		if !strings.Contains(pac, want) {
			t.Errorf("PAC lacks %q:\n%s", want, pac)
		}
	}
	if strings.Contains(pac, "dnsResolve") {
		t.Error("PAC must not resolve names")
	}
}

func TestConnectTunnel(t *testing.T) {
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	dial, _ := direct(t)
	s := &Server{Dial: dial}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Eager client: payload right behind the CONNECT head.
	_, _ = io.WriteString(c, "CONNECT "+echo.Addr().String()+" HTTP/1.1\r\nHost: "+echo.Addr().String()+"\r\n\r\nping")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("%q %v", buf, err)
	}
	_, _ = io.WriteString(c, "pong")
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("%q %v", buf, err)
	}
}

func TestConnectFailure(t *testing.T) {
	s := &Server{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, io.ErrUnexpectedEOF }}
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, _ := net.Dial("tcp", s.Addr())
	defer c.Close()
	_, _ = io.WriteString(c, "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatal(resp, err)
	}
}

func TestPACEscaping(t *testing.T) {
	p := PAC("127.0.0.1:1", []string{"evil\"); alert(1); (\"", "ok.example"})
	if strings.Contains(p, "alert") || !strings.Contains(p, "ok.example") {
		t.Fatal(p)
	}
}

func TestPortRange(t *testing.T) {
	dial, _ := direct(t)
	s := &Server{Dial: dial}
	if err := s.Listen(""); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !strings.HasPrefix(s.PACURL(), "http://127.0.0.1:") {
		t.Fatal(s.PACURL())
	}
}
