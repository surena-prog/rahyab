// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package censorlab

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/quicx"
	"github.com/rahyab/rahyab-core/strategy"
	"github.com/rahyab/rahyab-core/tlsx"
	"github.com/rahyab/rahyab-core/warp"
)

// The lab runs only inside the namespaces built by scripts/censor-lab.sh,
// which passes the PIDs holding the router and server network namespaces.
//
//	client netns (this process) c0 10.77.0.1 ── r0 [censor] r1 ── s0 10.77.0.2 server netns
const (
	serverIP   = "10.77.0.2"
	masqueSNI  = "consumer-masque.cloudflareclient.com"
	freeSNI    = "www.example.org"
	serverHops = 4
	tcpPort    = 443
	quicPort   = 443
	wgPort     = 2408
	attemptTO  = 2500 * time.Millisecond
)

type lab struct {
	censor *Censor
	caps   strategy.Capabilities
}

func labPIDs(t *testing.T) (int, int) {
	r, _ := strconv.Atoi(os.Getenv("RAHYAB_LAB_ROUTER_PID"))
	s, _ := strconv.Atoi(os.Getenv("RAHYAB_LAB_SERVER_PID"))
	if r == 0 || s == 0 {
		t.Skip("censor lab: run scripts/censor-lab.sh")
	}
	return r, s
}

func setup(t *testing.T) *lab {
	rpid, spid := labPIDs(t)
	if err := DisableOffloads("c0"); err != nil {
		t.Fatal(err)
	}
	c := &Censor{Blocked: []string{"cloudflareclient.com"}, ServerHops: serverHops}
	if testing.Verbose() {
		c.Logf = t.Logf
	}
	var br *Bridge
	if err := InNetns(rpid, func() (err error) {
		br, err = c.Open("r0", "r1")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	br.Start()
	t.Cleanup(br.Close)

	var tl net.Listener
	var uq, uw *net.UDPConn
	if err := InNetns(spid, func() (err error) {
		if err = DisableOffloads("s0"); err != nil {
			return err
		}
		cert, err := selfSigned()
		if err != nil {
			return err
		}
		if tl, err = tls.Listen("tcp4", net.JoinHostPort(serverIP, strconv.Itoa(tcpPort)),
			&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}); err != nil {
			return err
		}
		if uq, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(serverIP), Port: quicPort}); err != nil {
			return err
		}
		uw, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(serverIP), Port: wgPort})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tl.Close(); uq.Close(); uw.Close() })
	go serveTLS(tl)
	go echoUDP(uq)
	go echoUDP(uw)

	return &lab{censor: c, caps: strategy.Capabilities{
		TCPTTL: desync.CanSetTCPTTL(), UDPTTL: desync.CanSetUDPTTL(), OOB: desync.CanSendOOB(),
	}}
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{masqueSNI, freeSNI}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func serveTLS(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = io.Copy(c, c)
		}()
	}
}

func echoUDP(c *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, a, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, _ = c.WriteToUDP(buf[:n], a)
	}
}

// tryTCP is what masque-h2 does on the wire: a TLS handshake (one
// ClientHello write, desynced by plan) followed by application data.
func tryTCP(plan *desync.TCPPlan, sni string) error {
	d := net.Dialer{Timeout: attemptTO}
	raw, err := d.Dial("tcp4", net.JoinHostPort(serverIP, strconv.Itoa(tcpPort)))
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(attemptTO))
	c := tls.Client(desync.Wrap(raw, plan), &tls.Config{ServerName: sni, InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err := c.Handshake(); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	msg := []byte("rahyab-lab")
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return fmt.Errorf("echo: %w", err)
	}
	return nil
}

// tryUDP sends plan's decoys, then the real first packet, and waits for
// the server to echo the real packet.
func tryUDP(plan *desync.UDPPlan, port int, real []byte) error {
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return err
	}
	defer c.Close()
	dst := &net.UDPAddr{IP: net.ParseIP(serverIP), Port: port}
	if _, err := plan.Run(desync.UDPConnSender(c, dst)); err != nil {
		return fmt.Errorf("decoys: %w", err)
	}
	if _, err := c.WriteToUDP(real, dst); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(attemptTO))
	buf := make([]byte, 2048)
	for {
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			return fmt.Errorf("no answer: %w", err)
		}
		if bytes.Equal(buf[:n], real) {
			return nil
		}
	}
}

func quicInitial(t testing.TB, sni string) []byte {
	ch := tlsx.BuildClientHello(tlsx.HelloOptions{SNI: sni, ALPN: []string{"h3"}, QUIC: true})
	b, err := quicx.BuildInitial(ch, quicx.InitialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wgInit() []byte {
	b := make([]byte, 148)
	_, _ = rand.Read(b)
	b[0], b[1], b[2], b[3] = 1, 0, 0, 0
	return b
}

func (l *lab) try(t testing.TB, s *strategy.Strategy) error {
	switch s.Transport {
	case warp.MasqueH2:
		return tryTCP(s.TCP, masqueSNI)
	case warp.MasqueH3:
		return tryUDP(s.UDP, quicPort, quicInitial(t, masqueSNI))
	case warp.WireGuard:
		return tryUDP(s.UDP, wgPort, wgInit())
	}
	return errors.New("unknown transport")
}

// TestLabCensorWorks checks the model itself: unmodified handshakes to the
// blocked name fail, everything else passes.
func TestLabCensorWorks(t *testing.T) {
	l := setup(t)
	for _, p := range []Profile{Off, Segment, SegmentRST, Stream} {
		l.censor.SetProfile(p)
		if err := tryTCP(nil, freeSNI); err != nil {
			t.Errorf("%s: unblocked name failed: %v", p, err)
		}
		err := tryTCP(nil, masqueSNI)
		if p == Off && err != nil {
			t.Errorf("off: %v", err)
		}
		if p != Off && err == nil {
			t.Errorf("%s: blocked name got through", p)
		}
		if p == SegmentRST && err != nil && !isReset(err) {
			t.Errorf("%s: expected a reset, got %v", p, err)
		}
	}
	l.censor.SetProfile(UDPFirst)
	if err := tryUDP(nil, quicPort, quicInitial(t, freeSNI)); err != nil {
		t.Errorf("quic with unblocked name: %v", err)
	}
	if err := tryUDP(nil, quicPort, quicInitial(t, masqueSNI)); err == nil {
		t.Error("quic with blocked name got through")
	}
	if err := tryUDP(nil, wgPort, wgInit()); err == nil {
		t.Error("wireguard handshake got through")
	}
	// Path length: a low-TTL packet is seen by the censor but not delivered.
	l.censor.SetProfile(Off)
	ttlPlan := &desync.UDPPlan{Fakes: []*desync.UDPFake{{Blob: "rnd", Repeats: 1, TTL: serverHops - 1}}}
	if l.caps.UDPTTL {
		if err := ttlPlan.Validate(); err == nil {
			before := l.censor.Stats().Expired
			_ = tryUDP(ttlPlan, quicPort, quicInitial(t, freeSNI))
			if l.censor.Stats().Expired == before {
				t.Error("low-TTL decoy reached the server")
			}
		}
	}
}

func isReset(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "reset") || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF))
}

// expect lists outcomes the strategies must keep (true = gets through).
// Anything not listed is only reported.
var expect = map[Profile]map[string]bool{
	Segment: {
		"h2-plain": false, "h2-tlsrec-sni": true, "h2-tlsrec-mid": true, "h2-split-mid": true,
		"h2-split-host": true, "h2-frag-xray": true,
	},
	SegmentRST: {"h2-plain": false, "h2-tlsrec-sni": true, "h2-split-mid": true},
	Stream: {
		"h2-plain": false, "h2-split-mid": false, "h2-tlsrec-sni": true, "h2-tlsrec-mid": true,
		"h2-frag-xray": true,
	},
	UDPFirst: {
		"h3-plain": false, "wg-plain": false, "h3-fake-ir6": true, "h3-fake-google6": true,
		"h3-noise": true, "wg-junk-rnd5": true, "wg-junk-dns": true,
	},
}

// TestLabStrategies runs every built-in strategy that this machine can run
// against each censor profile of its protocol, checks the expectations and
// writes a Markdown matrix to $RAHYAB_LAB_REPORT.
func TestLabStrategies(t *testing.T) {
	l := setup(t)
	type row struct {
		s   *strategy.Strategy
		res map[Profile]error
	}
	var rows []row
	var skipped []string
	for _, s := range strategy.BuiltIn() {
		if ok, why := s.Supported(l.caps); !ok {
			skipped = append(skipped, fmt.Sprintf("%s (%s)", s.ID, why))
			continue
		}
		rows = append(rows, row{s: s, res: map[Profile]error{}})
	}
	tcpProfiles := []Profile{Off, Segment, SegmentRST, Stream}
	udpProfiles := []Profile{Off, UDPFirst}
	all := []Profile{Off, Segment, SegmentRST, Stream, UDPFirst}

	for _, p := range all {
		l.censor.SetProfile(p)
		for _, r := range rows {
			isTCP := r.s.Transport == warp.MasqueH2
			if (isTCP && !contains(tcpProfiles, p)) || (!isTCP && !contains(udpProfiles, p)) {
				continue
			}
			r.res[p] = l.try(t, r.s)
			ok := r.res[p] == nil
			if p == Off && !ok {
				t.Errorf("%s breaks the connection even without a censor: %v", r.s.ID, r.res[p])
			}
			if want, has := expect[p][r.s.ID]; has && want != ok {
				t.Errorf("%s vs %s: got through=%v, want %v (%v)", r.s.ID, p, ok, want, r.res[p])
			}
		}
	}

	// Report.
	var b strings.Builder
	fmt.Fprintf(&b, "### Censor lab\n\nServer %d hops away; blocked name `cloudflareclient.com`. Capabilities: TCP TTL %v, UDP TTL %v, OOB %v.\n\n",
		serverHops, l.caps.TCPTTL, l.caps.UDPTTL, l.caps.OOB)
	b.WriteString("| strategy | transport |")
	for _, p := range all {
		fmt.Fprintf(&b, " %s |", p)
	}
	b.WriteString("\n|---|---|" + strings.Repeat("---|", len(all)) + "\n")
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].s.Transport < rows[j].s.Transport })
	for _, r := range rows {
		fmt.Fprintf(&b, "| `%s` | %s |", r.s.ID, r.s.Transport)
		for _, p := range all {
			err, ran := r.res[p]
			switch {
			case !ran:
				b.WriteString(" |")
			case err == nil:
				b.WriteString(" ✅ |")
			default:
				b.WriteString(" ❌ |")
			}
		}
		b.WriteString("\n")
	}
	if len(skipped) > 0 {
		fmt.Fprintf(&b, "\nNot run here: %s\n", strings.Join(skipped, ", "))
	}
	t.Log("\n" + b.String())
	if path := os.Getenv("RAHYAB_LAB_REPORT"); path != "" {
		_ = os.WriteFile(path, []byte(b.String()), 0o644)
	}
}

func contains(ps []Profile, p Profile) bool {
	for _, x := range ps {
		if x == p {
			return true
		}
	}
	return false
}
