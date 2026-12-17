// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package warp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"net/netip"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/netx"
)

// A minimal, stand-alone implementation of the WireGuard handshake
// initiation (Noise_IKpsk2, see the WireGuard whitepaper §5.4.2). It is used
// only to probe endpoints quickly: send one initiation, wait for the 92 byte
// response. No session keys are derived and no data is ever sent.

const (
	wgConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1    = "mac1----"
	// WGInitiationSize and WGResponseSize are the wire sizes of the messages.
	WGInitiationSize = 148
	WGResponseSize   = 92
)

func wgHash(parts ...[]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func wgHMAC(key, data []byte) [32]byte {
	m := hmac.New(func() hash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	m.Write(data)
	var out [32]byte
	m.Sum(out[:0])
	return out
}

func wgKDF2(key, input []byte) (t1, t2 [32]byte) {
	t0 := wgHMAC(key, input)
	t1 = wgHMAC(t0[:], []byte{1})
	t2 = wgHMAC(t0[:], append(t1[:], 2))
	return
}

func wgKDF1(key, input []byte) [32]byte {
	t0 := wgHMAC(key, input)
	return wgHMAC(t0[:], []byte{1})
}

func tai64n(t time.Time) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b, uint64(t.Unix())+(1<<62))
	binary.BigEndian.PutUint32(b[8:], uint32(t.Nanosecond()))
	return b
}

// BuildInitiation creates a handshake initiation from the static key pair
// (priv) to the responder public key (peerPub). reserved is written into
// bytes 1..3 after MAC1 is computed, the way WARP clients do it.
func BuildInitiation(priv, peerPub []byte, reserved [3]byte, sender uint32) ([]byte, error) {
	if len(priv) != 32 || len(peerPub) != 32 {
		return nil, errors.New("wg: keys must be 32 bytes")
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	ePriv := make([]byte, 32)
	if _, err := rand.Read(ePriv); err != nil {
		return nil, err
	}
	ePub, err := curve25519.X25519(ePriv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, WGInitiationSize)
	msg[0] = 1
	binary.LittleEndian.PutUint32(msg[4:8], sender)

	c := wgHash([]byte(wgConstruction))
	h := wgHash(c[:], []byte(wgIdentifier))
	h = wgHash(h[:], peerPub)

	c = wgKDF1(c[:], ePub)
	copy(msg[8:40], ePub)
	h = wgHash(h[:], ePub)

	ss, err := curve25519.X25519(ePriv, peerPub)
	if err != nil {
		return nil, err
	}
	var k [32]byte
	c, k = wgKDF2(c[:], ss)
	aead, _ := chacha20poly1305.New(k[:])
	nonce := make([]byte, chacha20poly1305.NonceSize)
	static := aead.Seal(nil, nonce, pub, h[:])
	copy(msg[40:88], static)
	h = wgHash(h[:], static)

	ss, err = curve25519.X25519(priv, peerPub)
	if err != nil {
		return nil, err
	}
	c, k = wgKDF2(c[:], ss)
	aead, _ = chacha20poly1305.New(k[:])
	ts := aead.Seal(nil, nonce, tai64n(time.Now()), h[:])
	copy(msg[88:116], ts)

	macKey := wgHash([]byte(wgLabelMAC1), peerPub)
	mac, _ := blake2s.New128(macKey[:])
	mac.Write(msg[:116])
	copy(msg[116:132], mac.Sum(nil))
	// mac2 stays zero (no cookie)
	copy(msg[1:4], reserved[:])
	return msg, nil
}

// ProbeResult is the outcome of one endpoint probe.
type ProbeResult struct {
	Endpoint  netip.AddrPort
	LocalPort uint16 // source port of the probe
	RTT       time.Duration
	Err       error
}

// ProbeWireGuard sends one handshake initiation (optionally preceded by
// decoys) from a new socket and waits for a valid handshake response.
func ProbeWireGuard(ctx context.Context, d *netx.Dialer, p *WireGuardProfile, ep netip.AddrPort, decoys *desync.UDPPlan, timeout time.Duration) ProbeResult {
	if err := ctx.Err(); err != nil {
		return ProbeResult{Endpoint: ep, Err: err}
	}
	if d == nil {
		d = &netx.Dialer{}
	}
	conn, err := d.ListenUDP(ctx, net.UDPAddrFromAddrPort(ep).IP)
	if err != nil {
		return ProbeResult{Endpoint: ep, Err: err}
	}
	defer conn.Close()
	return ProbeWireGuardOn(ctx, conn, p, ep, decoys, timeout)
}

// ProbeWireGuardOn probes from conn (left open). The WARP edge spreads flows
// over servers by their addresses and ports, and a share of them never
// answers a given device; ProbeResult.LocalPort tells the caller which
// source port reached one that does, so the tunnel can reuse it.
func ProbeWireGuardOn(ctx context.Context, conn *net.UDPConn, p *WireGuardProfile, ep netip.AddrPort, decoys *desync.UDPPlan, timeout time.Duration) ProbeResult {
	res := ProbeResult{Endpoint: ep}
	if err := ctx.Err(); err != nil {
		res.Err = err
		return res
	}
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		res.LocalPort = uint16(la.Port)
	}
	priv, err1 := base64.StdEncoding.DecodeString(p.PrivateKey)
	peer, err2 := base64.StdEncoding.DecodeString(p.PeerPublicKey)
	if err := errors.Join(err1, err2); err != nil {
		res.Err = err
		return res
	}
	var sidb [4]byte
	_, _ = rand.Read(sidb[:])
	sender := binary.LittleEndian.Uint32(sidb[:])
	msg, err := BuildInitiation(priv, peer, p.Reserved, sender)
	if err != nil {
		res.Err = err
		return res
	}
	addr := net.UDPAddrFromAddrPort(ep)
	if !decoys.Empty() {
		if _, err := decoys.RunContext(ctx, desync.UDPConnSender(conn, addr)); err != nil {
			res.Err = err
			return res
		}
	}
	start := time.Now()
	if _, err := conn.WriteToUDP(msg, addr); err != nil {
		res.Err = err
		return res
	}
	deadline := start.Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			res.Err = fmt.Errorf("no handshake response: %w", err)
			return res
		}
		if from.Addr().Unmap() != ep.Addr().Unmap() || n != WGResponseSize || buf[0] != 2 {
			continue
		}
		if binary.LittleEndian.Uint32(buf[8:12]) != sender {
			continue
		}
		res.RTT = time.Since(start)
		return res
	}
}
