// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package strategy

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/tlsx"
	"github.com/rahyab/rahyab-core/warp"
)

// ParseList parses a strategy list. Blank lines and # comments are skipped.
// Errors carry the line number; onError (optional) receives them and parsing
// continues, otherwise the first error is returned.
func ParseList(text string, onError func(line int, err error)) ([]*Strategy, error) {
	var out []*Strategy
	seen := map[string]bool{}
	for i, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, err := ParseLine(line)
		if err == nil && seen[s.ID] {
			err = fmt.Errorf("duplicate id %q", s.ID)
		}
		if err != nil {
			if onError == nil {
				return nil, fmt.Errorf("line %d: %w", i+1, err)
			}
			onError(i+1, err)
			continue
		}
		seen[s.ID] = true
		out = append(out, s)
	}
	return out, nil
}

// ParseLine parses "id | name | transport | steps | tags".
func ParseLine(line string) (*Strategy, error) {
	cols := strings.Split(line, "|")
	if len(cols) < 4 || len(cols) > 5 {
		return nil, fmt.Errorf("expected: id | name | transport | steps [| tags]")
	}
	for i := range cols {
		cols[i] = strings.TrimSpace(cols[i])
	}
	t, err := warp.ParseTransport(cols[2])
	if err != nil {
		return nil, err
	}
	s := &Strategy{ID: cols[0], Name: cols[1], Transport: t}
	if s.Name == "" {
		s.Name = s.ID
	}
	if err := s.applySteps(cols[3]); err != nil {
		return nil, err
	}
	if len(cols) > 4 && cols[4] != "" {
		for _, tag := range strings.Split(cols[4], ",") {
			if tag = strings.TrimSpace(tag); tag != "" {
				s.Tags = append(s.Tags, tag)
			}
		}
	}
	if s.Raw != "" && !s.HasTag("root") {
		s.Tags = append(s.Tags, "root")
	}
	return s, s.Validate()
}

func (s *Strategy) tcp() *desync.TCPPlan {
	if s.TCP == nil {
		s.TCP = &desync.TCPPlan{}
	}
	return s.TCP
}

func (s *Strategy) udp() *desync.UDPPlan {
	if s.UDP == nil {
		s.UDP = &desync.UDPPlan{}
	}
	return s.UDP
}

func (s *Strategy) applySteps(steps string) error {
	if steps == "" || steps == "-" {
		return nil
	}
	s.Steps = steps
	var zapret []string
	for _, tok := range strings.Fields(steps) {
		if strings.HasPrefix(tok, "--") {
			zapret = append(zapret, tok)
			continue
		}
		if err := s.applyStep(tok); err != nil {
			return err
		}
	}
	if len(zapret) == 0 {
		return nil
	}
	// Translate on a copy: either everything maps to socket techniques, or
	// the whole zapret2 profile is kept for the root engine (never half/half).
	c, err := s.clone()
	if err != nil {
		return err
	}
	if rest := c.importZapret(zapret); len(rest) == 0 {
		*s = *c
		return nil
	}
	s.Raw = strings.Join(zapret, " ")
	return nil
}

func (s *Strategy) clone() (*Strategy, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var c Strategy
	return &c, json.Unmarshal(b, &c)
}

// params parses "fn:k=v:k=v". Values may contain '@' and ',' but not ':'.
func params(tok string) (string, map[string]string, error) {
	parts := strings.Split(tok, ":")
	m := map[string]string{}
	for _, part := range parts[1:] {
		k, v, ok := strings.Cut(part, "=")
		if !ok || k == "" {
			return "", nil, fmt.Errorf("malformed parameter %q", part)
		}
		if _, exists := m[k]; exists {
			return "", nil, fmt.Errorf("duplicate parameter %q", k)
		}
		m[k] = v
	}
	return parts[0], m, nil
}

func onlyParams(tok string, p map[string]string, allowed ...string) error {
	for key := range p {
		ok := false
		for _, name := range allowed {
			if key == name {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("%s: unknown parameter %q", tok, key)
		}
	}
	return nil
}

func intRange(s string) (desync.Range, error) {
	a, b, ok := strings.Cut(s, "-")
	lo, err := strconv.Atoi(a)
	if err != nil {
		return desync.Range{}, fmt.Errorf("bad range %q", s)
	}
	hi := lo
	if ok {
		if hi, err = strconv.Atoi(b); err != nil {
			return desync.Range{}, fmt.Errorf("bad range %q", s)
		}
	}
	return desync.Range{Min: lo, Max: hi}, nil
}

func msRange(s string) (desync.DurRange, error) {
	r, err := intRange(strings.TrimSuffix(s, "ms"))
	if err != nil {
		return desync.DurRange{}, err
	}
	if r.Min < 0 || r.Max < r.Min || r.Max > int((2*time.Second)/time.Millisecond) {
		return desync.DurRange{}, fmt.Errorf("bad duration range %q (expected 0..2000ms)", s)
	}
	return desync.DurRange{Min: time.Duration(r.Min) * time.Millisecond, Max: time.Duration(r.Max) * time.Millisecond}, nil
}

func (s *Strategy) applyStep(tok string) error {
	fn, p, err := params(tok)
	if err != nil {
		return fmt.Errorf("%s: %w", tok, err)
	}
	switch fn {
	case "split":
		if err := onlyParams(tok, p, "pos"); err != nil {
			return err
		}
		ms, err := tlsx.ParseMarkers(def(p["pos"], "2"))
		if err != nil {
			return err
		}
		t := s.tcp()
		t.Split = append(t.Split, ms...)
	case "disorder":
		if err := onlyParams(tok, p, "pos", "ttl"); err != nil {
			return err
		}
		ms, err := tlsx.ParseMarkers(def(p["pos"], "2"))
		if err != nil {
			return err
		}
		t := s.tcp()
		t.Split = append(t.Split, ms...)
		t.Disorder = true
		if v, ok := p["ttl"]; ok {
			if t.DisorderTTL, err = strconv.Atoi(v); err != nil {
				return fmt.Errorf("%s: bad ttl", tok)
			}
		}
	case "tlsrec":
		if err := onlyParams(tok, p, "rnd", "pos"); err != nil {
			return err
		}
		if p["rnd"] != "" && p["pos"] != "" {
			return fmt.Errorf("%s: rnd and pos are mutually exclusive", tok)
		}
		t := s.tcp()
		if r, ok := p["rnd"]; ok {
			rr, err := intRange(r)
			if err != nil {
				return err
			}
			t.TLSRecRandom = &rr
		} else {
			ms, err := tlsx.ParseMarkers(def(p["pos"], "sniext+1"))
			if err != nil {
				return err
			}
			t.TLSRec = append(t.TLSRec, ms...)
		}
	case "chunk":
		if err := onlyParams(tok, p, "len"); err != nil {
			return err
		}
		r, err := intRange(def(p["len"], "10-30"))
		if err != nil {
			return err
		}
		s.tcp().Chunk = &r
	case "delay":
		if err := onlyParams(tok, p, "ms"); err != nil {
			return err
		}
		d, err := msRange(def(p["ms"], "1"))
		if err != nil {
			return err
		}
		s.tcp().Delay = &d
	case "oob":
		if err := onlyParams(tok, p, "pos", "byte"); err != nil {
			return err
		}
		m, err := tlsx.ParseMarker(def(p["pos"], "midsld"))
		if err != nil {
			return err
		}
		var b uint64
		if v, ok := p["byte"]; ok {
			if b, err = strconv.ParseUint(v, 0, 8); err != nil {
				return fmt.Errorf("%s: bad byte", tok)
			}
		}
		s.tcp().OOB = &desync.OOB{At: m, Byte: byte(b)}
	case "fake":
		if err := onlyParams(tok, p, "blob", "repeats", "ttl", "gap"); err != nil {
			return err
		}
		f := &desync.UDPFake{Blob: p["blob"], Repeats: 1}
		if f.Blob == "" {
			return fmt.Errorf("%s: blob is required", tok)
		}
		var err error
		if v, ok := p["repeats"]; ok {
			if f.Repeats, err = strconv.Atoi(v); err != nil {
				return fmt.Errorf("%s: bad repeats", tok)
			}
		}
		if v, ok := p["ttl"]; ok {
			if f.TTL, err = strconv.Atoi(v); err != nil {
				return fmt.Errorf("%s: bad ttl", tok)
			}
		}
		if v, ok := p["gap"]; ok {
			d, err := msRange(v)
			if err != nil {
				return err
			}
			if d.Min != d.Max {
				return fmt.Errorf("%s: gap must be a single duration", tok)
			}
			f.Gap = d.Min
		}
		u := s.udp()
		u.Fakes = append(u.Fakes, f)
	case "settle":
		if err := onlyParams(tok, p, "ms"); err != nil {
			return err
		}
		d, err := msRange(def(p["ms"], "1"))
		if err != nil {
			return err
		}
		if d.Min != d.Max {
			return fmt.Errorf("%s: settle must be a single duration", tok)
		}
		s.udp().Settle = d.Min
	default:
		return fmt.Errorf("unknown step %q", fn)
	}
	return nil
}

func def(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// zapret2 blob names that have an equivalent here.
var zapretBlobs = map[string]string{
	"quic_google": "quic_google", "fake_default_quic": "quic_google",
	"tls_google": "tls_google", "stun": "stun", "stun_fake": "stun",
	"dns": "dns", "zero64": "zero@64",
}

// importZapret translates the socket-compatible subset of zapret2 profile
// arguments. It returns the arguments it could not translate; if any remain,
// the caller keeps the whole profile for the root engine.
func (s *Strategy) importZapret(args []string) []string {
	var rest []string
	for _, a := range args {
		k, v, _ := strings.Cut(a, "=")
		switch k {
		case "--payload", "--filter-l7":
			continue // the transport already defines the payload
		case "--lua-desync":
			if !s.translateDesync(v) {
				rest = append(rest, a)
			}
		default:
			rest = append(rest, a)
		}
	}
	return rest
}

func (s *Strategy) translateDesync(v string) bool {
	fn, p, err := params(v)
	if err != nil {
		return false
	}
	onlyKeys := func(allowed ...string) bool {
		for k := range p {
			ok := false
			for _, a := range allowed {
				ok = ok || k == a
			}
			if !ok {
				return false
			}
		}
		return true
	}
	switch {
	case fn == "multisplit" && s.Transport == warp.MasqueH2 && onlyKeys("pos"):
		return s.applyStep("split:pos="+def(p["pos"], "2")) == nil
	case fn == "multidisorder" && s.Transport == warp.MasqueH2 && onlyKeys("pos"):
		// socket approximation: first segment lost (low TTL), retransmitted after the rest
		return s.applyStep("disorder:pos="+def(p["pos"], "2")) == nil
	case fn == "oob" && s.Transport == warp.MasqueH2 && onlyKeys("urp", "byte", "char"):
		pos := def(p["urp"], "1")
		if pos == "b" {
			pos = "1"
		}
		return s.applyStep("oob:pos="+pos) == nil
	case fn == "fake" && s.Transport != warp.MasqueH2 && onlyKeys("blob", "repeats", "ip_ttl", "ip6_ttl"):
		blob, ok := zapretBlobs[p["blob"]]
		if !ok {
			return false
		}
		step := "fake:blob=" + blob + ":repeats=" + def(p["repeats"], "1")
		if t := p["ip_ttl"]; t != "" {
			step += ":ttl=" + t
		}
		return s.applyStep(step) == nil
	}
	return false
}

// ZapretArgs renders the strategy as zapret2 profile arguments for the root
// engine: Raw if present, otherwise a translation of the socket plans.
func (s *Strategy) ZapretArgs() string {
	if s.Raw != "" {
		return s.Raw
	}
	var a []string
	if t := s.TCP; !t.Empty() {
		a = append(a, "--payload=tls_client_hello")
		if len(t.Split) > 0 {
			fn := "multisplit"
			if t.Disorder {
				fn = "multidisorder"
			}
			a = append(a, "--lua-desync="+fn+":pos="+tlsx.FormatMarkers(t.Split))
		}
		if t.OOB != nil {
			a = append(a, "--lua-desync=oob:urp="+t.OOB.At.String())
		}
	}
	if u := s.UDP; !u.Empty() {
		if s.Transport == warp.MasqueH3 {
			a = append(a, "--payload=quic_initial")
		}
		for _, f := range u.Fakes {
			x := "--lua-desync=fake:blob=" + f.Blob + ":repeats=" + strconv.Itoa(f.Repeats)
			if f.TTL > 0 {
				x += ":ip_ttl=" + strconv.Itoa(f.TTL) + ":ip6_ttl=" + strconv.Itoa(f.TTL)
			}
			a = append(a, x)
		}
	}
	return strings.Join(a, " ")
}
