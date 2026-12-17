// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package warp

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahyab/rahyab-core/desync"
	"github.com/rahyab/rahyab-core/tlsx"
)

// fakeAPI imitates the subset of the WARP consumer API the core uses.
type fakeAPI struct {
	mu      sync.Mutex
	devices map[string]map[string]string // id -> last request body
	failReg bool
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("CF-Client-Version") == "" || !strings.HasPrefix(r.URL.Path, "/"+DefaultAPIVersion+"/reg") {
		http.Error(w, `{"errors":[{"code":1000,"message":"bad request"}]}`, 400)
		return
	}
	var body map[string]string
	_ = json.NewDecoder(r.Body).Decode(&body)
	path := strings.TrimPrefix(r.URL.Path, "/"+DefaultAPIVersion)
	device := func(id string) map[string]any {
		return map[string]any{
			"id": id, "token": "tok-" + id,
			"config": map[string]any{
				"client_id": base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4}),
				"peers": []any{map[string]any{"public_key": "PEER", "endpoint": map[string]any{
					"v4": "162.159.192.1:0", "v6": "[2606:4700:d0::a29f:c001]:0", "host": "engage.cloudflareclient.com:2408"}}},
				"interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2", "v6": "2606:4700:110:8a36::1"}},
			},
		}
	}
	switch {
	case r.Method == http.MethodPost && path == "/reg":
		if f.failReg {
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"errors":[{"code":1015,"message":"rate limited"}]}`))
			return
		}
		if body["key"] == "" || body["tos"] == "" || body["key_type"] != KeyTypeCurve25519 {
			http.Error(w, "{}", 400)
			return
		}
		id := "dev" + string(rune('0'+len(f.devices)))
		f.devices[id] = body
		_ = json.NewEncoder(w).Encode(device(id))
	case strings.HasPrefix(path, "/reg/"):
		id := strings.TrimPrefix(path, "/reg/")
		id, sub, _ := strings.Cut(id, "/")
		if f.devices[id] == nil || r.Header.Get("Authorization") != "Bearer tok-"+id {
			http.Error(w, `{"errors":[{"code":1001,"message":"unauthorized"}]}`, 401)
			return
		}
		switch {
		case r.Method == http.MethodPatch:
			if body["key_type"] != KeyTypeP256 || body["tunnel_type"] != TunMasque {
				http.Error(w, "{}", 400)
				return
			}
			f.devices[id] = body
			d := device(id)
			delete(d, "token")
			d["config"].(map[string]any)["peers"] = []any{map[string]any{"public_key": "-----BEGIN PUBLIC KEY-----\nX\n-----END PUBLIC KEY-----\n",
				"endpoint": map[string]any{"v4": "162.159.198.1:0", "v6": "[2606:4700:103::1]:0"}}}
			_ = json.NewEncoder(w).Encode(d)
		case r.Method == http.MethodPut && sub == "account":
			if body["license"] == "" {
				http.Error(w, "{}", 400)
				return
			}
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodDelete:
			delete(f.devices, id)
		default:
			_ = json.NewEncoder(w).Encode(device(id))
		}
	default:
		http.Error(w, "{}", 404)
	}
}

func newFake(t *testing.T, tcp *desync.TCPPlan) (*fakeAPI, *API) {
	f := &fakeAPI{devices: map[string]map[string]string{}}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	api := NewAPI(APIOptions{Host: "example.com", ConnectIPs: []string{"127.0.0.1"}, Port: u.Port(), RootCAs: pool, TCP: tcp})
	return f, api
}

func TestAccountLifecycle(t *testing.T) {
	// the API handshake goes through the TLS desync like in production
	tcp := &desync.TCPPlan{TLSRec: []tlsx.Marker{{Base: "sniext", Offset: 1}}, Split: []tlsx.Marker{{Offset: 1}}}
	f, api := newFake(t, tcp)
	path := filepath.Join(t.TempDir(), "account.json")
	acct, err := LoadAccount(path)
	if err != nil || acct.Masque != nil {
		t.Fatal(acct, err)
	}
	save := func() error { return acct.Save(path) }
	ctx := context.Background()
	if err := acct.EnsureWireGuard(ctx, api, save); err != nil {
		t.Fatal(err)
	}
	w := acct.WireGuard
	if w.EndpointV4 != "162.159.192.1" || w.EndpointV6 != "2606:4700:d0::a29f:c001" || w.Reserved != [3]byte{1, 2, 3} || w.AddrV4 != "172.16.0.2" {
		t.Fatalf("%+v", w)
	}
	if err := acct.EnsureMasque(ctx, api, "rahyab-test", save); err != nil {
		t.Fatal(err)
	}
	m := acct.Masque
	if !m.Enrolled || m.Token != "tok-dev1" || m.EndpointV4 != "162.159.198.1" || !strings.Contains(m.PeerPublicKey, "PUBLIC KEY") {
		t.Fatalf("%+v", m)
	}
	if _, err := m.ECKey(); err != nil {
		t.Fatal(err)
	}
	if f.devices["dev1"]["name"] != "rahyab-test" {
		t.Fatal("device name not sent")
	}
	// idempotent: no new devices
	if err := acct.EnsureMasque(ctx, api, "", save); err != nil || len(f.devices) != 2 {
		t.Fatal(err, len(f.devices))
	}
	re, err := LoadAccount(path)
	if err != nil || re.Masque == nil || re.Masque.PrivateKey != m.PrivateKey || re.WireGuard.Reserved != w.Reserved {
		t.Fatalf("reload %v %+v", err, re)
	}
	if err := api.SetLicense(ctx, m.DeviceID, m.Token, "abc-123"); err != nil {
		t.Fatal(err)
	}
	if err := api.SetLicense(ctx, m.DeviceID, "wrong", "abc-123"); err == nil {
		t.Fatal("expected unauthorized")
	}
	if err := api.Unregister(ctx, w.DeviceID, w.Token); err != nil || len(f.devices) != 1 {
		t.Fatal(err)
	}
}

func TestAPIErrorParsed(t *testing.T) {
	f, api := newFake(t, nil)
	f.failReg = true
	_, err := api.Register(context.Background(), "a2V5", KeyTypeCurve25519, TunWireGuard, "", "")
	var ae *APIError
	if !asAPIError(err, &ae) || ae.Status != 429 || len(ae.Codes) != 1 || ae.Codes[0] != 1015 {
		t.Fatalf("%v", err)
	}
}

func asAPIError(err error, target **APIError) bool {
	for err != nil {
		if e, ok := err.(*APIError); ok {
			*target = e
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func TestWireGuardProbeHonorsPreCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := ProbeWireGuard(ctx, nil, nil, netip.AddrPort{}, nil, time.Second)
	if !errors.Is(res.Err, context.Canceled) {
		t.Fatalf("probe error = %v, want context.Canceled", res.Err)
	}
}

func TestEndpoints(t *testing.T) {
	if got := RandomWireGuardEndpoints(-1); len(got) != 0 {
		t.Fatalf("negative sample count returned %d endpoints", len(got))
	}
	for _, tr := range []Transport{MasqueH3, MasqueH2, WireGuard} {
		if len(DefaultEndpoints(tr)) == 0 {
			t.Fatalf("no endpoints for %s", tr)
		}
	}
	for _, ep := range DefaultEndpoints(MasqueH2) {
		if ep.Port() != 443 {
			t.Fatalf("h2 endpoint %v", ep)
		}
	}
	r := NewRotator([]netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:1"), netip.MustParseAddrPort("1.1.1.2:2")})
	a, b := r.Next(), r.Next()
	if a == b {
		t.Fatal("rotator repeated endpoint")
	}
	eps := RandomWireGuardEndpoints(20)
	if len(eps) != 20 {
		t.Fatal(len(eps))
	}
	if ep, err := ParseEndpoint("162.159.192.5", 2408); err != nil || ep.Port() != 2408 {
		t.Fatal(ep, err)
	}
	if ep, err := ParseEndpoint("[2606:4700:d0::1]:500", 2408); err != nil || ep.Port() != 500 {
		t.Fatal(ep, err)
	}
	if _, err := ParseEndpoint("nope", 1); err == nil {
		t.Fatal("expected error")
	}
	for in, want := range map[string]string{"162.159.198.1:0": "162.159.198.1", "[2606:4700::1]:0": "2606:4700::1", "host:0": "", "": ""} {
		if got := stripPort(in); got != want {
			t.Errorf("stripPort(%q)=%q", in, got)
		}
	}
	for _, s := range []string{"h3", "h2", "wg", "masque-h3", "wireguard"} {
		if _, err := ParseTransport(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

func TestBuildInitiationShape(t *testing.T) {
	priv, _, _ := NewWireGuardKey()
	_, peer, _ := NewWireGuardKey()
	pkt, err := BuildInitiation(priv, peer, [3]byte{7, 8, 9}, 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) != 148 || pkt[0] != 1 || pkt[1] != 7 || pkt[3] != 9 {
		t.Fatalf("len=%d head=%x", len(pkt), pkt[:4])
	}
}
