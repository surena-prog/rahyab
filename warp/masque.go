// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/netx"
)

const (
	// MasqueSNI is the TLS server name of the consumer MASQUE service.
	MasqueSNI = "consumer-masque.cloudflareclient.com"
	// MasqueConnectURI is the CONNECT-IP URI template target.
	MasqueConnectURI = "https://cloudflareaccess.com"
	// TunnelMTU is the MTU inside the MASQUE tunnel.
	TunnelMTU = 1280
)

// ErrAccessDenied means the server rejected the client certificate: the key
// is not enrolled (any more) and the device must be re-registered.
var ErrAccessDenied = errors.New("warp: device key rejected (tls: access denied), re-register")

// ErrWrongBackend: the edge answered with a server that is not the MASQUE
// service (over HTTP/2 a share of connections to the same address land on
// a generic *.cloudflareclient.com host that rejects CONNECT-IP). It says
// nothing about censorship; a new connection usually reaches the right one.
var ErrWrongBackend = errors.New("warp: server key does not match the pinned key (not the MASQUE backend)")

// MasqueTLSConfig builds the mutual-TLS config: a short lived self-signed
// client certificate for the enrolled key, and pinning of the server key
// returned at enrollment (the server certificate is not issued for the SNI).
func MasqueTLSConfig(p *MasqueProfile, sni string) (*tls.Config, error) {
	if p == nil || !p.Enrolled {
		return nil, errors.New("warp: MASQUE profile not enrolled")
	}
	key, err := p.ECKey()
	if err != nil {
		return nil, fmt.Errorf("warp: private key: %w", err)
	}
	pinned, err := parsePEMPublicKey(p.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("warp: peer key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	if sni == "" {
		sni = MasqueSNI
	}
	return &tls.Config{
		Certificates:       []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		ServerName:         sni,
		NextProtos:         []string{http3.NextProtoH3},
		InsecureSkipVerify: true, // replaced by the key pin below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("warp: server sent no certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok || !pub.Equal(pinned) {
				return ErrWrongBackend
			}
			return nil
		},
	}, nil
}

func parsePEMPublicKey(s string) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil {
		return nil, errors.New("not PEM")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("not an ECDSA key")
	}
	return ec, nil
}

// MasqueDialConfig configures one MASQUE connection attempt.
type MasqueDialConfig struct {
	Profile   *MasqueProfile
	Endpoint  netip.AddrPort
	HTTP2     bool
	Dialer    *netx.Dialer
	UDP       *desync.UDPPlan // HTTP/3: decoys before the QUIC Initial
	TCP       *desync.TCPPlan // HTTP/2: ClientHello desync
	SNI       string
	KeepAlive time.Duration // default 25s
	Timeout   time.Duration // whole connect (handshake + CONNECT-IP), default 12s
	// OnDecoys is called with the decoy statistics (for logs).
	OnDecoys func(desync.UDPStats)
}

// MasqueSession is one established CONNECT-IP tunnel.
type MasqueSession struct {
	IP        *connectip.Conn
	Endpoint  netip.AddrPort
	HTTP2     bool
	Handshake time.Duration
	closeFns  []func()
	once      sync.Once
}

// Close tears the session down.
func (s *MasqueSession) Close() {
	s.once.Do(func() {
		_ = s.IP.Close()
		for i := len(s.closeFns) - 1; i >= 0; i-- {
			s.closeFns[i]()
		}
	})
}

func accessDenied(err error) error {
	if err != nil && strings.Contains(err.Error(), "access denied") {
		return ErrAccessDenied
	}
	return err
}

// DialMasque establishes a MASQUE tunnel. parent bounds the lifetime of the
// session (HTTP/2 streams live as long as their request context).
func DialMasque(parent context.Context, c MasqueDialConfig) (*MasqueSession, error) {
	tlsConf, err := MasqueTLSConfig(c.Profile, c.SNI)
	if err != nil {
		return nil, err
	}
	if c.Timeout == 0 {
		c.Timeout = 12 * time.Second
	}
	if c.KeepAlive == 0 {
		c.KeepAlive = 25 * time.Second
	}
	if c.Dialer == nil {
		c.Dialer = &netx.Dialer{}
	}
	if !c.Endpoint.IsValid() {
		return nil, errors.New("warp: no endpoint")
	}
	if c.HTTP2 {
		return dialH2(parent, c, tlsConf)
	}
	return dialH3(parent, c, tlsConf)
}

func dialH3(parent context.Context, c MasqueDialConfig, tlsConf *tls.Config) (*MasqueSession, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, c.Timeout)
	defer cancel()
	ep := net.UDPAddrFromAddrPort(c.Endpoint)
	udp, err := c.Dialer.ListenUDP(ctx, ep.IP)
	if err != nil {
		return nil, err
	}
	if !c.UDP.Empty() {
		st, err := c.UDP.RunContext(ctx, desync.UDPConnSender(udp, ep))
		if err != nil {
			_ = udp.Close()
			return nil, fmt.Errorf("decoys: %w", err)
		}
		if c.OnDecoys != nil {
			c.OnDecoys(st)
		}
	}
	// The real Initial leaves from the same socket as the decoys.
	// A 20 byte connection id avoids sporadic PROTOCOL_VIOLATION closes by the server.
	qtr := &quic.Transport{Conn: udp, ConnectionIDLength: 20}
	qconf := &quic.Config{
		EnableDatagrams:      true,
		KeepAlivePeriod:      c.KeepAlive,
		MaxIdleTimeout:       c.KeepAlive * 3,
		HandshakeIdleTimeout: c.Timeout,
	}
	qconn, err := qtr.Dial(ctx, ep, tlsConf, qconf)
	if err != nil {
		_ = qtr.Close()
		_ = udp.Close()
		return nil, accessDenied(fmt.Errorf("quic: %w", err))
	}
	h3 := &http3.Transport{
		EnableDatagrams:    true,
		DisableCompression: true,
		// SETTINGS_H3_DATAGRAM_00 (draft value) is still expected by the server
		AdditionalSettings: map[uint64]uint64{0x276: 1},
	}
	cc := h3.NewClientConn(qconn)
	closeAll := func() {
		_ = h3.Close()
		_ = qconn.CloseWithError(0, "")
		_ = qtr.Close()
		_ = udp.Close()
	}
	// CONNECT-IP does not watch ctx while waiting for the response; closing
	// the QUIC connection unblocks it when the deadline passes.
	stop := context.AfterFunc(ctx, func() { _ = qconn.CloseWithError(0, "connect timeout") })
	ipc, rsp, err := connectip.Dial(ctx, cc, uritemplate.MustNew(MasqueConnectURI), "cf-connect-ip",
		http.Header{"User-Agent": {""}}, true)
	stop()
	if err != nil {
		closeAll()
		return nil, accessDenied(fmt.Errorf("connect-ip: %w", err))
	}
	if rsp.StatusCode != http.StatusOK {
		_ = ipc.Close()
		closeAll()
		return nil, fmt.Errorf("connect-ip: %s", rsp.Status)
	}
	return &MasqueSession{IP: ipc, Endpoint: c.Endpoint, Handshake: time.Since(start), closeFns: []func(){closeAll}}, nil
}

// h2BackendAttempts bounds the reconnects after ErrWrongBackend (about half
// of the HTTP/2 connections hit it, so four attempts fail ~6% of the time).
const h2BackendAttempts = 5

func dialH2TLS(ctx context.Context, c MasqueDialConfig, addr string, conf *tls.Config) (net.Conn, error) {
	raw, err := c.Dialer.DialTCP(ctx, addr)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(desync.Wrap(raw, c.TCP), conf)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		if errors.Is(err, ErrWrongBackend) {
			return nil, ErrWrongBackend
		}
		return nil, err
	}
	return tc, nil
}

func dialH2(parent context.Context, c MasqueDialConfig, tlsConf *tls.Config) (*MasqueSession, error) {
	start := time.Now()
	conf := tlsConf.Clone()
	conf.NextProtos = []string{"h2"}
	addr := c.Endpoint.String()
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			var err error
			for range h2BackendAttempts {
				var tc net.Conn
				if tc, err = dialH2TLS(ctx, c, addr, conf); !errors.Is(err, ErrWrongBackend) {
					return tc, err
				}
			}
			return nil, err
		},
		ReadIdleTimeout: c.KeepAlive,
		PingTimeout:     10 * time.Second,
	}
	client := &http.Client{Transport: tr}
	hdr := http.Header{"User-Agent": {""}}
	hdr.Set("cf-connect-proto", "cf-connect-ip")
	hdr.Set("pq-enabled", "false")

	// the stream lives as long as sessCtx; the timer only bounds the setup
	sessCtx, sessCancel := context.WithCancel(parent)
	timer := time.AfterFunc(c.Timeout, sessCancel)
	ipc, rsp, err := connectip.DialH2(sessCtx, client, uritemplate.MustNew(MasqueConnectURI), hdr)
	timedOut := !timer.Stop()
	closeAll := func() {
		sessCancel()
		tr.CloseIdleConnections()
	}
	if err != nil {
		closeAll()
		if timedOut {
			err = fmt.Errorf("%w: %v", context.DeadlineExceeded, err)
		}
		return nil, accessDenied(fmt.Errorf("connect-ip/h2: %w", err))
	}
	if rsp.StatusCode != http.StatusOK {
		_ = ipc.Close()
		closeAll()
		return nil, fmt.Errorf("connect-ip/h2: %s", rsp.Status)
	}
	return &MasqueSession{IP: ipc, Endpoint: c.Endpoint, HTTP2: true, Handshake: time.Since(start), closeFns: []func(){closeAll}}, nil
}
