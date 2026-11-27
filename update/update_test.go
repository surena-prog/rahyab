// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package update

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestSignVerifyFetchStore(t *testing.T) {
	priv, pub, _ := GenerateKey()
	_, otherPub, _ := GenerateKey()
	v, err := NewVerifier(otherPub, pub)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Sign(&Bundle{Version: 5, Strategies: "a | A | h2 | split:pos=1 | ir", Expires: time.Now().Add(time.Hour)}, priv)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Verify(env, 4)
	if err != nil || b.Version != 5 {
		t.Fatal(b, err)
	}
	if _, err := v.Verify(env, 5); !errors.Is(err, ErrOld) {
		t.Fatal("replay of the same version must fail", err)
	}
	tampered := append([]byte{}, env...)
	tampered[20] ^= 1
	if _, err := v.Verify(tampered, 0); err == nil {
		t.Fatal("tampered accepted")
	}
	only, _ := NewVerifier(otherPub)
	if _, err := only.Verify(env, 0); !errors.Is(err, ErrUntrusted) {
		t.Fatal(err)
	}
	v.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := v.Verify(env, 0); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	v.Now = time.Now

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"payload":"x"}`)) }))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(env) }))
	defer good.Close()
	got, data, err := v.Fetch(context.Background(), http.DefaultClient, []string{"http://127.0.0.1:1/x", bad.URL, good.URL}, 1)
	if err != nil || got.Version != 5 {
		t.Fatal(err)
	}
	st := Store{Path: filepath.Join(t.TempDir(), "bundle.json")}
	if st.Load(v) != nil {
		t.Fatal("empty store")
	}
	if err := st.Save(data); err != nil {
		t.Fatal(err)
	}
	if b := st.Load(v); b == nil || b.Version != 5 {
		t.Fatal("reload")
	}
}
