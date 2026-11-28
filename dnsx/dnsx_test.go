// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package dnsx

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dohServer answers every A query with addr after delay.
func dohServer(t *testing.T, addr string, delay time.Duration, hits *atomic.Int32) Server {
	t.Helper()
	ip := netip.MustParseAddr(addr)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		body, _ := io.ReadAll(r.Body)
		var p dnsmessage.Parser
		h, err := p.Start(body)
		if err != nil {
			http.Error(w, "bad", 400)
			return
		}
		q, _ := p.Question()
		time.Sleep(delay)
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true}, Questions: []dnsmessage.Question{q}}
		if q.Type == dnsmessage.TypeA && ip.Is4() {
			m.Answers = append(m.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AResource{A: ip.As4()},
			})
		}
		b, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(b)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ap := netip.MustParseAddrPort(srv.Listener.Addr().String())
	return Server{Name: addr, Host: "example.com", IPs: []netip.Addr{ap.Addr()}, Port: ap.Port()}
}

func pool(t *testing.T) *Resolver {
	// httptest certificates are issued for example.com and 127.0.0.1.
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	return &Resolver{NoSys: true, RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, Stagger: 50 * time.Millisecond}
}

func TestBogus(t *testing.T) {
	for _, a := range []string{"10.10.34.35", "127.0.0.1", "0.0.0.0", "192.168.1.1", "fe80::1", "::ffff:10.10.34.34", "100.64.0.1"} {
		if !Bogus(netip.MustParseAddr(a)) {
			t.Errorf("%s should be bogus", a)
		}
	}
	for _, a := range []string{"162.159.137.105", "1.1.1.1", "2606:4700::1111"} {
		if Bogus(netip.MustParseAddr(a)) {
			t.Errorf("%s should be fine", a)
		}
	}
}

// A fast resolver that answers with a block-page address must lose to a
// slower honest one.
func TestRefusesPoisonedAnswer(t *testing.T) {
	r := pool(t)
	var honestHits atomic.Int32
	r.Servers = []Server{
		dohServer(t, "10.10.34.35", 0, nil),
		dohServer(t, "162.159.137.105", 150*time.Millisecond, &honestHits),
	}
	got, err := r.LookupNetIP(context.Background(), "ip4", "api.cloudflareclient.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].String() != "162.159.137.105" {
		t.Fatalf("got %v", got)
	}
	// Cached: no new query.
	before := honestHits.Load()
	if _, err := r.LookupNetIP(context.Background(), "ip4", "api.cloudflareclient.com"); err != nil {
		t.Fatal(err)
	}
	if honestHits.Load() != before {
		t.Fatal("cache not used")
	}
	// The honest resolver is now preferred.
	if eps := r.endpoints(); eps[0].srv.Name != "162.159.137.105" {
		t.Fatalf("best not first: %v", eps[0].srv.Name)
	}
}

func TestOnlyPoisoned(t *testing.T) {
	r := pool(t)
	r.Servers = []Server{dohServer(t, "10.10.34.36", 0, nil)}
	_, err := r.LookupNetIP(context.Background(), "ip4", "blocked.example")
	if !errors.Is(err, ErrPoisoned) {
		t.Fatalf("err = %v", err)
	}
}

// A resolver that never answers must not delay the others beyond the
// stagger.
func TestDeadResolverDoesNotBlock(t *testing.T) {
	r := pool(t)
	dead, err := net.Listen("tcp", "127.0.0.1:0") // accepts, never speaks TLS
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	dp, _ := strconv.Atoi(dead.Addr().(*net.TCPAddr).AddrPort().String()[len("127.0.0.1:"):])
	r.Servers = []Server{
		{Name: "dead", Host: "example.com", IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: uint16(dp)},
		dohServer(t, "1.2.3.4", 0, nil),
	}
	start := time.Now()
	got, err := r.LookupNetIP(context.Background(), "ip4", "x.example")
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %s", d)
	}
}

func TestLiteralIP(t *testing.T) {
	r := &Resolver{NoSys: true, Servers: []Server{}}
	got, err := r.LookupNetIP(context.Background(), "ip", "162.159.198.1")
	if err != nil || got[0].String() != "162.159.198.1" {
		t.Fatal(got, err)
	}
}

// RAHYAB_LIVE=1 go test ./dnsx -run Live
func TestLiveDoH(t *testing.T) {
	if os.Getenv("RAHYAB_LIVE") == "" {
		t.Skip("set RAHYAB_LIVE=1")
	}
	r := &Resolver{NoSys: true, Logf: t.Logf}
	got, err := r.LookupNetIP(context.Background(), "ip4", "api.cloudflareclient.com")
	if err != nil {
		t.Fatal(err)
	}
	t.Log(got)
}
