// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package masquetest runs a local MASQUE (CONNECT-IP) server over HTTP/3 and
// HTTP/2 that imitates the Cloudflare consumer endpoint closely enough for
// end-to-end tests: mutual TLS with a pinned ECDSA server key, "cf-connect-ip"
// over HTTP/3 datagrams, and DATAGRAM capsules over an HTTP/2 CONNECT stream.
// Every session gets a network stack (10.9.0.1) serving a cdn-cgi/trace page.
package masquetest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/rahyab/rahyab-core/tunnel"
	"github.com/rahyab/rahyab-core/warp"
)

// Server is a running test server.
type Server struct {
	H3       netip.AddrPort
	H2       netip.AddrPort
	Profile  *warp.MasqueProfile // an enrolled client profile accepted by the server
	TraceURL string
	Sessions atomic.Int32
	// WrongH2 makes the next n HTTP/2 connections present a certificate
	// with another key, like the generic hosts of the real edge.
	WrongH2 atomic.Int32

	h3s *http3.Server
	h2s *http.Server
	udp net.PacketConn
	tcp net.Listener
}

func selfSigned(key *ecdsa.PrivateKey) (tls.Certificate, error) {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"masque.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// Start starts both listeners on 127.0.0.1.
func Start() (*Server, error) {
	skey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ckey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert, err := selfSigned(skey)
	if err != nil {
		return nil, err
	}
	spub, _ := x509.MarshalPKIXPublicKey(&skey.PublicKey)
	cder, _ := x509.MarshalECPrivateKey(ckey)
	s := &Server{
		Profile: &warp.MasqueProfile{
			DeviceID: "test", Token: "t",
			PrivateKey:    base64.StdEncoding.EncodeToString(cder),
			PeerPublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spub})),
			AddrV4:        "172.16.0.2",
			Enrolled:      true,
		},
		TraceURL: "http://10.9.0.1/cdn-cgi/trace",
	}
	verifyClient := func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("no client certificate")
		}
		c, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		if pk, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || !pk.Equal(&ckey.PublicKey) {
			return errors.New("unknown client key")
		}
		return nil
	}
	base := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, VerifyPeerCertificate: verifyClient}

	// HTTP/3
	s.udp, err = net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	h3conf := base.Clone()
	h3conf.NextProtos = []string{http3.NextProtoH3}
	s.h3s = &http3.Server{
		TLSConfig:       h3conf,
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		Handler:         http.HandlerFunc(s.serveH3),
	}
	go s.h3s.Serve(s.udp)
	s.H3 = s.udp.LocalAddr().(*net.UDPAddr).AddrPort()

	// HTTP/2
	s.tcp, err = net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		s.Close()
		return nil, err
	}
	h2conf := base.Clone()
	h2conf.NextProtos = []string{"h2"}
	wkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrong, err := selfSigned(wkey)
	if err != nil {
		s.Close()
		return nil, err
	}
	h2conf.Certificates = nil
	h2conf.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if s.WrongH2.Add(-1) >= 0 {
			return &wrong, nil
		}
		s.WrongH2.Store(0)
		return &cert, nil
	}
	s.h2s = &http.Server{Handler: http.HandlerFunc(s.serveH2), TLSConfig: h2conf, Protocols: new(http.Protocols)}
	s.h2s.Protocols.SetHTTP2(true)
	go s.h2s.Serve(tls.NewListener(s.tcp, h2conf))
	s.H2 = s.tcp.Addr().(*net.TCPAddr).AddrPort()
	return s, nil
}

// Close stops the server.
func (s *Server) Close() {
	if s.h3s != nil {
		_ = s.h3s.Close()
	}
	if s.h2s != nil {
		_ = s.h2s.Close()
	}
	if s.udp != nil {
		_ = s.udp.Close()
	}
}

// remote is the far side of the tunnel: a netstack with an HTTP server.
func newRemote() (tun.Device, *netstack.Net, func(), error) {
	dev, tnet, err := tunnel.NewNetstack([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1280)
	if err != nil {
		return nil, nil, nil, err
	}
	ln, err := tnet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		dev.Close()
		return nil, nil, nil, err
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "fl=1\nip=104.28.0.2\ncolo=TST\nwarp=on\n")
	})}
	go hs.Serve(ln)
	return dev, tnet, func() { hs.Close(); dev.Close() }, nil
}

func (s *Server) serveH3(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Proto != "cf-connect-ip" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	p := &connectip.Proxy{}
	conn, err := p.Proxy(w, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	dev, _, stop, err := newRemote()
	if err != nil {
		return
	}
	defer stop()
	s.Sessions.Add(1)
	done := make(chan struct{})
	go func() { // remote -> client
		defer close(done)
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			if n == 1 {
				if _, err := conn.WritePacket(bufs[0][:sizes[0]]); err != nil {
					return
				}
			}
		}
	}()
	buf := make([]byte, 65535)
	for { // client -> remote
		n, err := conn.ReadPacket(buf, true)
		if err != nil {
			return
		}
		if _, err := dev.Write([][]byte{buf[:n]}, 0); err != nil {
			return
		}
	}
}

func (s *Server) serveH2(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Header.Get("cf-connect-proto") != "cf-connect-ip" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex()
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()
	dev, _, stop, err := newRemote()
	if err != nil {
		return
	}
	s.Sessions.Add(1)
	ctx, cancel := context.WithCancel(r.Context())
	writerDone := make(chan struct{})
	// the writer must be finished before the handler returns
	defer func() { cancel(); stop(); <-writerDone }()
	go func() {
		defer close(writerDone) // remote -> client: DATAGRAM capsules (type 0; payload = IP packet, as the Cloudflare H2 endpoint frames it)
		defer cancel()
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for ctx.Err() == nil {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil || n != 1 {
				return
			}
			pkt := bufs[0][:sizes[0]]
			frame := quicvarint.Append(nil, 0)
			frame = quicvarint.Append(frame, uint64(len(pkt)))
			frame = append(frame, pkt...)
			if _, err := w.Write(frame); err != nil {
				return
			}
			_ = rc.Flush()
		}
	}()
	br := quicvarint.NewReader(r.Body)
	for ctx.Err() == nil {
		typ, err := quicvarint.Read(br)
		if err != nil {
			return
		}
		l, err := quicvarint.Read(br)
		if err != nil || l > 65536 {
			return
		}
		payload := make([]byte, l)
		if _, err := io.ReadFull(br, payload); err != nil {
			return
		}
		if typ != 0 || len(payload) == 0 {
			continue
		}
		if _, err := dev.Write([][]byte{payload}, 0); err != nil {
			return
		}
	}
}
