// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// MasqueProfile is a device enrolled with a P-256 key for MASQUE.
type MasqueProfile struct {
	DeviceID      string `json:"device_id"`
	Token         string `json:"token"`
	PrivateKey    string `json:"private_key"`     // base64 SEC1 DER
	PeerPublicKey string `json:"peer_public_key"` // PEM, pinned on every handshake
	EndpointV4    string `json:"endpoint_v4,omitempty"`
	EndpointV6    string `json:"endpoint_v6,omitempty"`
	AddrV4        string `json:"addr_v4,omitempty"`
	AddrV6        string `json:"addr_v6,omitempty"`
	Enrolled      bool   `json:"enrolled"` // false: device created, key enrollment pending
}

// WireGuardProfile is a device registered with a Curve25519 key.
type WireGuardProfile struct {
	DeviceID      string  `json:"device_id"`
	Token         string  `json:"token"`
	PrivateKey    string  `json:"private_key"`     // base64
	PeerPublicKey string  `json:"peer_public_key"` // base64
	EndpointV4    string  `json:"endpoint_v4,omitempty"`
	EndpointV6    string  `json:"endpoint_v6,omitempty"`
	EndpointHost  string  `json:"endpoint_host,omitempty"`
	AddrV4        string  `json:"addr_v4,omitempty"`
	AddrV6        string  `json:"addr_v6,omitempty"`
	Reserved      [3]byte `json:"reserved"` // from config.client_id
}

// Account groups the WARP devices of one installation. MASQUE and WireGuard
// use different key types, so they are two devices.
type Account struct {
	Masque    *MasqueProfile    `json:"masque,omitempty"`
	WireGuard *WireGuardProfile `json:"wireguard,omitempty"`
	TOS       time.Time         `json:"tos_accepted"`
}

// LoadAccount reads an account file. A missing file returns an empty account.
func LoadAccount(path string) (*Account, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Account{}, nil
	}
	if err != nil {
		return nil, err
	}
	var a Account
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("account %s: %w", path, err)
	}
	return &a, nil
}

// Save writes the account atomically with 0600 permissions.
func (a *Account) Save(path string) error {
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// EnsureMasque registers and enrolls a MASQUE device if needed. It resumes a
// device whose key enrollment was interrupted instead of creating another one.
// save is called after every state change so progress survives a crash.
func (a *Account) EnsureMasque(ctx context.Context, api *API, deviceName string, save func() error) error {
	if a.Masque != nil && a.Masque.Enrolled {
		return nil
	}
	if a.Masque == nil || a.Masque.DeviceID == "" {
		// the API creates devices with a WireGuard-type key; MASQUE keys are enrolled afterwards
		dummy := make([]byte, 32)
		_, _ = rand.Read(dummy)
		d, err := api.Register(ctx, base64.StdEncoding.EncodeToString(dummy), KeyTypeCurve25519, TunWireGuard, "PC", "en_US")
		if err != nil {
			return fmt.Errorf("register: %w", err)
		}
		a.Masque = &MasqueProfile{DeviceID: d.ID, Token: d.Token}
		a.TOS = time.Now()
		if err := save(); err != nil {
			return err
		}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return err
	}
	d, err := api.UpdateKey(ctx, a.Masque.DeviceID, a.Masque.Token, base64.StdEncoding.EncodeToString(pubDER), KeyTypeP256, TunMasque, deviceName)
	if err != nil {
		return fmt.Errorf("enroll key: %w", err)
	}
	if len(d.Config.Peers) == 0 {
		return errors.New("enroll key: response without peers")
	}
	peer := d.Config.Peers[0]
	m := a.Masque
	m.PrivateKey = base64.StdEncoding.EncodeToString(privDER)
	m.PeerPublicKey = peer.PublicKey
	m.EndpointV4 = stripPort(peer.Endpoint.V4)
	m.EndpointV6 = stripPort(peer.Endpoint.V6)
	m.AddrV4 = d.Config.Interface.Addresses.V4
	m.AddrV6 = d.Config.Interface.Addresses.V6
	m.Enrolled = true
	return save()
}

// EnsureWireGuard registers a WireGuard device if needed.
func (a *Account) EnsureWireGuard(ctx context.Context, api *API, save func() error) error {
	if a.WireGuard != nil && a.WireGuard.PeerPublicKey != "" {
		return nil
	}
	priv, pub, err := NewWireGuardKey()
	if err != nil {
		return err
	}
	d, err := api.Register(ctx, base64.StdEncoding.EncodeToString(pub), KeyTypeCurve25519, TunWireGuard, "PC", "en_US")
	if err != nil {
		return fmt.Errorf("register: %w", err)
	}
	if len(d.Config.Peers) == 0 {
		return errors.New("register: response without peers")
	}
	peer := d.Config.Peers[0]
	w := &WireGuardProfile{
		DeviceID:      d.ID,
		Token:         d.Token,
		PrivateKey:    base64.StdEncoding.EncodeToString(priv),
		PeerPublicKey: peer.PublicKey,
		EndpointV4:    stripPort(peer.Endpoint.V4),
		EndpointV6:    stripPort(peer.Endpoint.V6),
		EndpointHost:  peer.Endpoint.Host,
		AddrV4:        d.Config.Interface.Addresses.V4,
		AddrV6:        d.Config.Interface.Addresses.V6,
	}
	if cid, err := base64.StdEncoding.DecodeString(d.Config.ClientID); err == nil && len(cid) >= 3 {
		copy(w.Reserved[:], cid[:3])
	}
	a.WireGuard = w
	a.TOS = time.Now()
	return save()
}

// NewWireGuardKey generates a clamped Curve25519 key pair.
func NewWireGuardKey() (priv, pub []byte, err error) {
	priv = make([]byte, 32)
	if _, err = rand.Read(priv); err != nil {
		return nil, nil, err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	return priv, pub, err
}

// ECKey parses the MASQUE private key.
func (m *MasqueProfile) ECKey() (*ecdsa.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(m.PrivateKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseECPrivateKey(der)
}

// WGConfig renders a wg-quick compatible config (for interop / export).
func (w *WireGuardProfile) WGConfig(endpoint string) string {
	if endpoint == "" {
		endpoint = net.JoinHostPort(w.EndpointV4, "2408")
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "[Interface]\nPrivateKey = %s\nAddress = %s/32, %s/128\nDNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1280\n\n", w.PrivateKey, w.AddrV4, w.AddrV6)
	fmt.Fprintf(&sb, "[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = %s\nPersistentKeepalive = 25\n", w.PeerPublicKey, endpoint)
	fmt.Fprintf(&sb, "# reserved = %d,%d,%d\n", w.Reserved[0], w.Reserved[1], w.Reserved[2])
	return sb.String()
}

// stripPort turns "162.159.198.1:0" or "[2606:4700::1]:0" into a bare IP.
func stripPort(s string) string {
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	if net.ParseIP(s) == nil {
		return ""
	}
	return s
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
