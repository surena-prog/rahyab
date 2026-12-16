// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package desync

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/rahyab/rahyab-core/tlsx"
)

func mustMarkers(t *testing.T, s string) []tlsx.Marker {
	t.Helper()
	m, err := tlsx.ParseMarkers(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPrepareSplitAndDisorder(t *testing.T) {
	rec := tlsx.WrapRecord(tlsx.BuildClientHello(tlsx.HelloOptions{SNI: "www.example.com"}))
	p := &TCPPlan{Split: mustMarkers(t, "1,midsld"), Disorder: true}
	data, segs := p.Prepare(rec)
	if !bytes.Equal(data, rec) || len(segs) != 3 {
		t.Fatalf("segs %+v", segs)
	}
	l := tlsx.LayoutOf(rec)
	if segs[0].End != 1 || segs[1].End != l.Host+7 || !segs[0].LowTTL || segs[1].LowTTL {
		t.Fatalf("segs %+v", segs)
	}
}

func TestPrepareTLSRecThenSplit(t *testing.T) {
	rec := tlsx.WrapRecord(tlsx.BuildClientHello(tlsx.HelloOptions{SNI: "www.example.com"}))
	p := &TCPPlan{TLSRec: mustMarkers(t, "sniext+1"), Split: mustMarkers(t, "midsld"),
		OOB: &OOB{At: tlsx.Marker{Base: "host"}, Byte: 'X'}}
	data, segs := p.Prepare(rec)
	if len(data) != len(rec)+5 {
		t.Fatalf("len %d", len(data))
	}
	var joined []byte
	for _, s := range segs {
		joined = append(joined, data[s.Start:s.End]...)
	}
	if !bytes.Equal(joined, data) {
		t.Fatal("segments do not cover data")
	}
	oob := 0
	for _, s := range segs {
		if s.OOB {
			oob++
		}
	}
	if oob != 1 || len(segs) != 3 {
		t.Fatalf("segs %+v", segs)
	}
}

// selfSignedServer starts a TLS server on loopback that echoes one line.
func selfSignedServer(t *testing.T) (addr string, stop func()) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"www.example.com"}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	l, err := tls.Listen("tcp4", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64)
				n, err := c.Read(buf)
				if err == nil {
					_, _ = c.Write(buf[:n])
				}
			}()
		}
	}()
	return l.Addr().String(), func() { l.Close() }
}

// Every plan must leave a byte stream that a standard TLS stack accepts.
func TestPlansAgainstRealTLSServer(t *testing.T) {
	addr, stop := selfSignedServer(t)
	defer stop()
	plans := map[string]*TCPPlan{
		"split":         {Split: mustMarkers(t, "1,midsld")},
		"tlsrec":        {TLSRec: mustMarkers(t, "sniext+1")},
		"tlsrec+split":  {TLSRec: mustMarkers(t, "sniext+1,midsld"), Split: mustMarkers(t, "1,host+2")},
		"tlsrec_random": {TLSRecRandom: &Range{20, 60}, Chunk: &Range{10, 30}},
		"chunk+delay":   {Chunk: &Range{5, 40}, Delay: &DurRange{0, 2 * time.Millisecond}},
	}
	if CanSetTCPTTL() {
		plans["disorder"] = &TCPPlan{Split: mustMarkers(t, "1,midsld"), Disorder: true, DisorderTTL: 64}
	}
	if CanSendOOB() {
		plans["oob"] = &TCPPlan{OOB: &OOB{At: tlsx.Marker{Base: "midsld"}, Byte: 0}}
	}
	for name, p := range plans {
		t.Run(name, func(t *testing.T) {
			if err := p.Validate(); err != nil {
				t.Fatal(err)
			}
			raw, err := net.Dial("tcp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			applied := false
			c := Wrap(raw, p).(*Conn)
			c.OnApply = func([]byte, []Segment) { applied = true }
			tc := tls.Client(c, &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true})
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			if err := tc.Handshake(); err != nil {
				t.Fatalf("handshake: %v", err)
			}
			if _, err := tc.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			if _, err := tc.Read(buf); err != nil || string(buf) != "ping" {
				t.Fatalf("echo %q %v", buf, err)
			}
			tc.Close()
			if !applied {
				t.Fatal("plan was not applied")
			}
		})
	}
}

func TestTCPPlanRejectsInvertedDelayRange(t *testing.T) {
	plan := &TCPPlan{Delay: &DurRange{Min: 10 * time.Millisecond, Max: 2 * time.Millisecond}}
	if err := plan.Validate(); err == nil {
		t.Fatal("expected inverted delay range to be rejected")
	}
}

func TestUDPPlanRejectsUnboundedDelays(t *testing.T) {
	cases := map[string]*UDPPlan{
		"negative settle":     {Settle: -time.Millisecond},
		"settle over budget":  {Settle: maxUDPDelayBudget + time.Millisecond},
		"aggregate fake gaps": {Fakes: []*UDPFake{{Blob: "rnd@10", Repeats: 100, Gap: 21 * time.Millisecond}}},
		"nil fake":            {Fakes: []*UDPFake{nil}},
	}
	for name, plan := range cases {
		t.Run(name, func(t *testing.T) {
			if err := plan.Validate(); err == nil {
				t.Fatal("expected invalid delay plan")
			}
		})
	}
}

func TestUDPPlanRunContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	plan := &UDPPlan{Fakes: []*UDPFake{{Blob: "rnd@10", Repeats: 3, Gap: time.Second}}}
	stats, err := plan.RunContext(ctx, Sender{Send: func([]byte) error {
		calls++
		cancel()
		return nil
	}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RunContext error = %v, want context.Canceled", err)
	}
	if calls != 1 || stats.Packets != 1 {
		t.Fatalf("sent %d packets, stats=%+v; expected only the first packet", calls, stats)
	}
}

func TestUDPPlanPropagatesSendError(t *testing.T) {
	wantErr := errors.New("socket failure")
	calls := 0
	plan := &UDPPlan{Fakes: []*UDPFake{{Blob: "rnd@10", Repeats: 3}}}
	stats, err := plan.Run(Sender{Send: func([]byte) error {
		calls++
		return wantErr
	}})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Run error = %v, want %v", err, wantErr)
	}
	if calls != 1 || stats.Packets != 0 {
		t.Fatalf("send calls=%d stats=%+v", calls, stats)
	}
}

func TestUDPPlan(t *testing.T) {
	srv, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer srv.Close()
	cli, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer cli.Close()
	p := &UDPPlan{Fakes: []*UDPFake{{Blob: "quic@www.aparat.com", Repeats: 2}, {Blob: "rnd@10-20", Repeats: 3}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := p.Run(UDPConnSender(cli, srv.LocalAddr().(*net.UDPAddr)))
	if err != nil || st.Packets != 5 {
		t.Fatalf("%+v %v", st, err)
	}
	buf := make([]byte, 2000)
	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	n, from, err := srv.ReadFromUDP(buf)
	if err != nil || n != 1200 || from.Port != cli.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("first decoy: n=%d from=%v err=%v", n, from, err)
	}
}
