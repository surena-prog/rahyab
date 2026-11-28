// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Package warp talks to the Cloudflare WARP consumer API (device
// registration, key enrollment, WARP+ license) and dials WARP tunnels over
// MASQUE (CONNECT-IP over HTTP/3 or HTTP/2) and WireGuard.
//
// The API client has its own dialer so that, on networks that block
// api.cloudflareclient.com by SNI, the registration TLS handshake can use the
// same TCP desync plans as the tunnel itself, and DNS poisoning can be
// bypassed with fixed IPs.
package warp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/netx"
)

const (
	DefaultAPIHost       = "api.cloudflareclient.com"
	DefaultAPIVersion    = "v0a4471"
	DefaultClientVersion = "a-6.35-4471"
	DefaultUserAgent     = "WARP for Android"
	maxAPIBody           = 1 << 20
)

// DefaultAPIFallbackIPs are tried after DNS when the system resolver fails or
// returns poisoned answers. The TLS certificate is always verified, so a
// stale IP can only fail, never be trusted.
var DefaultAPIFallbackIPs = []string{"162.159.137.105", "162.159.138.105", "162.159.143.174", "172.66.3.170"}

// APIOptions configures the API client.
type APIOptions struct {
	Dialer     *netx.Dialer
	TCP        *desync.TCPPlan // optional desync for the API TLS handshake
	ConnectIPs []string        // fixed IPs; empty = DNS then DefaultAPIFallbackIPs
	// Lookup resolves Host (e.g. dnsx with DNS-over-HTTPS); nil = the
	// system resolver through the protected dialer.
	Lookup        func(ctx context.Context, network, host string) ([]netip.Addr, error)
	Host          string
	Version       string
	ClientVersion string
	UserAgent     string
	Timeout       time.Duration
	Port          string         // default "443" (tests / self-hosted relays)
	RootCAs       *x509.CertPool // nil = system roots
}

// API is a WARP consumer API client.
type API struct {
	o  APIOptions
	hc *http.Client
}

// NewAPI creates a client. The zero APIOptions is valid.
func NewAPI(o APIOptions) *API {
	if o.Host == "" {
		o.Host = DefaultAPIHost
	}
	if o.Version == "" {
		o.Version = DefaultAPIVersion
	}
	if o.ClientVersion == "" {
		o.ClientVersion = DefaultClientVersion
	}
	if o.UserAgent == "" {
		o.UserAgent = DefaultUserAgent
	}
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Second
	}
	if o.Dialer == nil {
		o.Dialer = &netx.Dialer{}
	}
	if o.Port == "" {
		o.Port = "443"
	}
	a := &API{o: o}
	a.hc = &http.Client{
		Timeout: o.Timeout,
		Transport: &http.Transport{
			DialTLSContext:      a.dialTLS,
			ForceAttemptHTTP2:   false,
			MaxIdleConns:        2,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: o.Timeout,
		},
	}
	return a
}

func (a *API) candidates(ctx context.Context) []string {
	if len(a.o.ConnectIPs) > 0 {
		return a.o.ConnectIPs
	}
	var out []string
	rctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	lookup := a.o.Lookup
	if lookup == nil {
		lookup = a.o.Dialer.Resolver().LookupNetIP
	}
	if ips, err := lookup(rctx, "ip", a.o.Host); err == nil {
		for _, ip := range ips {
			ip = ip.Unmap()
			if !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsUnspecified() {
				out = append(out, ip.String())
			}
		}
	}
	// IPv4 first: many Iranian networks have broken IPv6.
	slices.SortStableFunc(out, func(a, b string) int {
		return boolCmp(strings.Contains(a, ":"), strings.Contains(b, ":"))
	})
	for _, ip := range DefaultAPIFallbackIPs {
		if !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	return out
}

// dialTLS connects to the first candidate that completes a TLS handshake.
// Candidates are tried concurrently, started apiStagger apart (or as soon
// as one fails), so a black-holed address costs no more than the stagger.
func (a *API) dialTLS(ctx context.Context, _, _ string) (net.Conn, error) {
	const apiStagger = 400 * time.Millisecond
	cands := a.candidates(ctx)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		c   *tls.Conn
		err error
	}
	results := make(chan res, len(cands))
	try := func(ip string) {
		raw, err := a.o.Dialer.DialTCP(ctx, net.JoinHostPort(ip, a.o.Port))
		if err != nil {
			results <- res{err: err}
			return
		}
		tc := tls.Client(desync.Wrap(raw, a.o.TCP), &tls.Config{
			ServerName: a.o.Host,
			NextProtos: []string{"http/1.1"},
			MinVersion: tls.VersionTLS12,
			RootCAs:    a.o.RootCAs,
		})
		hctx, hcancel := context.WithTimeout(ctx, 10*time.Second)
		err = tc.HandshakeContext(hctx)
		hcancel()
		if err != nil {
			_ = raw.Close()
			results <- res{err: fmt.Errorf("%s: %w", ip, err)}
			return
		}
		results <- res{c: tc}
	}
	var errs []error
	next, inflight := 0, 0
	timer := time.NewTimer(0)
	defer timer.Stop()
	for next < len(cands) || inflight > 0 {
		var tick <-chan time.Time
		if next < len(cands) {
			tick = timer.C
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick:
			go try(cands[next])
			next++
			inflight++
			timer.Reset(apiStagger)
		case r := <-results:
			inflight--
			if r.err == nil {
				cancel()
				go func(n int) { // close late winners
					for ; n > 0; n-- {
						if x := <-results; x.c != nil {
							_ = x.c.Close()
						}
					}
				}(inflight)
				return r.c, nil
			}
			errs = append(errs, r.err)
			if next < len(cands) {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(0)
			}
		}
	}
	return nil, fmt.Errorf("warp api: no reachable address: %w", errors.Join(errs...))
}

// APIError is an error returned by the WARP API.
type APIError struct {
	Status int
	Codes  []int
	Msg    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("warp api: HTTP %d: %s", e.Status, e.Msg)
}

func (a *API) do(ctx context.Context, method, path, token string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+a.o.Host+"/"+a.o.Version+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", a.o.UserAgent)
	req.Header.Set("CF-Client-Version", a.o.ClientVersion)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBody))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &APIError{Status: resp.StatusCode}
		var parsed struct {
			Errors []struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"errors"`
		}
		if json.Unmarshal(data, &parsed) == nil && len(parsed.Errors) > 0 {
			var msgs []string
			for _, x := range parsed.Errors {
				e.Codes = append(e.Codes, x.Code)
				msgs = append(msgs, x.Message)
			}
			e.Msg = strings.Join(msgs, "; ")
		} else {
			e.Msg = http.StatusText(resp.StatusCode)
		}
		return e
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Device is the subset of the registration response the core uses.
type Device struct {
	ID      string `json:"id"`
	Token   string `json:"token,omitempty"`
	Account struct {
		ID          string `json:"id"`
		AccountType string `json:"account_type"`
		WarpPlus    bool   `json:"warp_plus"`
		PremiumData int64  `json:"premium_data"`
		Quota       int64  `json:"quota"`
		License     string `json:"license"`
	} `json:"account"`
	Config struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4    string `json:"v4"`
				V6    string `json:"v6"`
				Host  string `json:"host"`
				Ports []int  `json:"ports"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// Key and tunnel types understood by the API.
const (
	KeyTypeCurve25519 = "curve25519"
	KeyTypeP256       = "secp256r1"
	TunWireGuard      = "wireguard"
	TunMasque         = "masque"
)

// Register creates a new device. The caller must have obtained the user's
// consent to the Cloudflare WARP terms of service.
func (a *API) Register(ctx context.Context, pubKeyB64, keyType, tunType, model, locale string) (*Device, error) {
	if model == "" {
		model = "PC"
	}
	if locale == "" {
		locale = "en_US"
	}
	req := map[string]string{
		"key":           pubKeyB64,
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		"model":         model,
		"serial_number": randomHex(8),
		"os_version":    "",
		"key_type":      keyType,
		"tunnel_type":   tunType,
		"locale":        locale,
	}
	var d Device
	if err := a.do(ctx, http.MethodPost, "/reg", "", req, &d); err != nil {
		return nil, err
	}
	if d.ID == "" || d.Token == "" {
		return nil, errors.New("warp api: registration response without id/token")
	}
	return &d, nil
}

// UpdateKey replaces the device key (used to enroll a MASQUE P-256 key).
func (a *API) UpdateKey(ctx context.Context, id, token, pubKeyB64, keyType, tunType, name string) (*Device, error) {
	req := map[string]string{"key": pubKeyB64, "key_type": keyType, "tunnel_type": tunType}
	if name != "" {
		req["name"] = name
	}
	var d Device
	if err := a.do(ctx, http.MethodPatch, "/reg/"+id, token, req, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// GetDevice returns the current device record.
func (a *API) GetDevice(ctx context.Context, id, token string) (*Device, error) {
	var d Device
	if err := a.do(ctx, http.MethodGet, "/reg/"+id, token, nil, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// SetLicense binds a WARP+ license key to the device's account.
func (a *API) SetLicense(ctx context.Context, id, token, license string) error {
	return a.do(ctx, http.MethodPut, "/reg/"+id+"/account", token, map[string]string{"license": license}, nil)
}

// Unregister deletes the device.
func (a *API) Unregister(ctx context.Context, id, token string) error {
	return a.do(ctx, http.MethodDelete, "/reg/"+id, token, nil, nil)
}

func boolCmp(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}
