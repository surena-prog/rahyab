// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package update distributes signed catalog bundles: strategy catalog,
// routing rules and endpoint lists can change faster than app releases
// (DPI rules in Iran change often). Bundles are signed with Ed25519 by the
// product owner; the core only accepts bundles signed by a trusted key,
// newer than the installed one and not expired. Bundles can be fetched from
// several mirrors or imported from a file shared offline (e.g. messenger).
package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// Bundle is the signed payload.
type Bundle struct {
	Version    int64             `json:"version"` // strictly increasing
	Issued     time.Time         `json:"issued"`
	Expires    time.Time         `json:"expires,omitempty"`
	MinCore    string            `json:"min_core,omitempty"`
	Strategies string            `json:"strategies,omitempty"` // full catalog in strategy text format
	Rules      string            `json:"rules,omitempty"`      // routing rules
	Endpoints  map[string]string `json:"endpoints,omitempty"`  // transport -> comma separated ip:port
	Notes      string            `json:"notes,omitempty"`
}

// Envelope is what is published.
type Envelope struct {
	Payload string `json:"payload"` // base64 JSON Bundle
	KeyID   string `json:"key_id"`
	Sig     string `json:"sig"` // base64 Ed25519 over the decoded payload bytes
}

// Errors.
var (
	ErrUntrusted = errors.New("update: unknown signing key")
	ErrBadSig    = errors.New("update: bad signature")
	ErrOld       = errors.New("update: bundle is not newer than the installed one")
	ErrExpired   = errors.New("update: bundle expired")
)

// KeyID is the first 8 bytes of the public key, hex.
func KeyID(pub ed25519.PublicKey) string { return fmt.Sprintf("%x", pub[:8]) }

// GenerateKey returns base64 private and public keys.
func GenerateKey() (priv, pub string, err error) {
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(sk), base64.StdEncoding.EncodeToString(pk), nil
}

// Sign creates an envelope.
func Sign(b *Bundle, privB64 string) ([]byte, error) {
	sk, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil || len(sk) != ed25519.PrivateKeySize {
		return nil, errors.New("update: bad private key")
	}
	if b.Issued.IsZero() {
		b.Issued = time.Now().UTC()
	}
	payload, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	priv := ed25519.PrivateKey(sk)
	env := Envelope{
		Payload: base64.StdEncoding.EncodeToString(payload),
		KeyID:   KeyID(priv.Public().(ed25519.PublicKey)),
		Sig:     base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload)),
	}
	return json.MarshalIndent(env, "", " ")
}

// Verifier checks envelopes against trusted keys.
type Verifier struct {
	keys map[string]ed25519.PublicKey
	Now  func() time.Time
}

// NewVerifier parses base64 public keys.
func NewVerifier(pubKeys ...string) (*Verifier, error) {
	v := &Verifier{keys: map[string]ed25519.PublicKey{}, Now: time.Now}
	for _, k := range pubKeys {
		b, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("update: bad public key %q", k)
		}
		v.keys[KeyID(b)] = b
	}
	return v, nil
}

// Verify checks signature, expiry and that the version is newer than
// installed (pass 0 to skip the version check).
func (v *Verifier) Verify(data []byte, installed int64) (*Bundle, error) {
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("update: %w", err)
	}
	pub, ok := v.keys[env.KeyID]
	if !ok {
		return nil, ErrUntrusted
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, ErrBadSig
	}
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	if err != nil || !ed25519.Verify(pub, payload, sig) {
		return nil, ErrBadSig
	}
	var b Bundle
	if err := json.Unmarshal(payload, &b); err != nil {
		return nil, fmt.Errorf("update: payload: %w", err)
	}
	if !b.Expires.IsZero() && v.Now().After(b.Expires) {
		return nil, ErrExpired
	}
	if installed > 0 && b.Version <= installed {
		return nil, ErrOld
	}
	return &b, nil
}

// Fetch downloads the first envelope that verifies from a list of mirrors.
func (v *Verifier) Fetch(ctx context.Context, hc *http.Client, urls []string, installed int64) (*Bundle, []byte, error) {
	var errs []error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		resp, err := hc.Do(req)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			errs = append(errs, fmt.Errorf("%s: HTTP %d %v", u, resp.StatusCode, err))
			continue
		}
		b, err := v.Verify(bytes.TrimSpace(data), installed)
		if err != nil {
			if errors.Is(err, ErrOld) {
				return nil, nil, err
			}
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
			continue
		}
		return b, data, nil
	}
	return nil, nil, errors.Join(errs...)
}

// Store keeps the installed bundle in a file.
type Store struct{ Path string }

// Load returns the installed bundle (nil if none), re-verified.
func (s Store) Load(v *Verifier) *Bundle {
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return nil
	}
	b, err := v.Verify(data, 0)
	if err != nil {
		return nil
	}
	return b
}

// Save writes an envelope atomically.
func (s Store) Save(data []byte) error {
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}
