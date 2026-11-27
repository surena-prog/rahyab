// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package blobs provides fake / decoy payloads for desync strategies.
//
// A blob is described by a short spec string:
//
//	quic_google        embedded QUIC Initial for www.google.com (from zapret2, MIT)
//	tls_google         embedded TLS ClientHello for www.google.com (from zapret2)
//	stun, dns, dtls, wg_init, quic_short   other embedded payloads (from zapret2)
//	quic@<sni>         freshly generated QUIC v1 Initial with that SNI
//	tls@<sni>          freshly generated TLS ClientHello record with that SNI
//	rnd@<n>[-<m>]      random bytes, length n (or random in [n,m])
//	zero@<n>           n zero bytes
//	hex@<hex>          literal bytes
//
// Generated blobs are produced on every call, so repeated fakes are not
// byte-identical (random, key share, connection ids differ).
package blobs

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/rahyab/rahyab-core/quicx"
	"github.com/rahyab/rahyab-core/tlsx"
)

//go:embed data/*.bin
var embedded embed.FS

var embeddedNames = map[string]string{
	"quic_google": "data/quic_initial_www_google_com.bin",
	"tls_google":  "data/tls_clienthello_www_google_com.bin",
	"stun":        "data/stun.bin",
	"dns":         "data/dns.bin",
	"dtls":        "data/dtls_clienthello_w3_org.bin",
	"wg_init":     "data/wireguard_initiation.bin",
	"quic_short":  "data/quic_short_header.bin",
}

// Source produces a payload. It may return a different payload each call.
type Source interface {
	Next() []byte
	Spec() string
}

type static struct {
	spec string
	data []byte
}

func (s static) Next() []byte { return s.data }
func (s static) Spec() string { return s.spec }

type genFunc struct {
	spec string
	fn   func() []byte
}

func (g genFunc) Next() []byte { return g.fn() }
func (g genFunc) Spec() string { return g.spec }

// Names lists the embedded blob names.
func Names() []string {
	out := make([]string, 0, len(embeddedNames))
	for k := range embeddedNames {
		out = append(out, k)
	}
	return out
}

// Parse resolves a blob spec.
func Parse(spec string) (Source, error) {
	spec = strings.TrimSpace(spec)
	if path, ok := embeddedNames[spec]; ok {
		data, err := embedded.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return static{spec, data}, nil
	}
	kind, arg, ok := strings.Cut(spec, "@")
	if !ok || arg == "" {
		return nil, fmt.Errorf("blob %q: unknown (use one of %v or kind@arg)", spec, Names())
	}
	switch kind {
	case "quic":
		if !validHost(arg) {
			return nil, fmt.Errorf("blob %q: bad host", spec)
		}
		return genFunc{spec, func() []byte {
			ch := tlsx.BuildClientHello(tlsx.HelloOptions{SNI: arg, ALPN: []string{"h3"}, QUIC: true})
			pkt, err := quicx.BuildInitial(ch, quicx.InitialOptions{})
			if err != nil {
				return nil
			}
			return pkt
		}}, nil
	case "tls":
		if !validHost(arg) {
			return nil, fmt.Errorf("blob %q: bad host", spec)
		}
		return genFunc{spec, func() []byte {
			return tlsx.WrapRecord(tlsx.BuildClientHello(tlsx.HelloOptions{
				SNI: arg, ALPN: []string{"h2", "http/1.1"}, SessionID: true, PadTo: 512,
			}))
		}}, nil
	case "rnd":
		lo, hi, err := parseRange(arg)
		if err != nil {
			return nil, fmt.Errorf("blob %q: %w", spec, err)
		}
		return genFunc{spec, func() []byte {
			b := make([]byte, RandInt(lo, hi))
			_, _ = rand.Read(b)
			return b
		}}, nil
	case "zero":
		n, err := strconv.Atoi(arg)
		if err != nil || n <= 0 || n > 65000 {
			return nil, fmt.Errorf("blob %q: bad size", spec)
		}
		return static{spec, make([]byte, n)}, nil
	case "hex":
		b, err := hex.DecodeString(strings.TrimPrefix(arg, "0x"))
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("blob %q: bad hex", spec)
		}
		return static{spec, b}, nil
	}
	return nil, fmt.Errorf("blob %q: unknown kind %q", spec, kind)
}

func parseRange(s string) (int, int, error) {
	a, b, hasRange := strings.Cut(s, "-")
	lo, err := strconv.Atoi(a)
	if err != nil || lo <= 0 {
		return 0, 0, fmt.Errorf("bad size %q", s)
	}
	hi := lo
	if hasRange {
		if hi, err = strconv.Atoi(b); err != nil || hi < lo {
			return 0, 0, fmt.Errorf("bad size range %q", s)
		}
	}
	if hi > 65000 {
		return 0, 0, fmt.Errorf("size %d too large", hi)
	}
	return lo, hi, nil
}

// RandInt returns a uniformly random int in [lo, hi].
func RandInt(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		return lo
	}
	return lo + int(n.Int64())
}

func validHost(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for _, c := range h {
		if !(c == '.' || c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
