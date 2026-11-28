// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package dnsx

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// DoH answers come from the network: parsing must never panic.
func FuzzParseAnswer(f *testing.F) {
	name := dnsmessage.MustNewName("api.cloudflareclient.com.")
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{162, 159, 137, 105}},
		}},
	}
	b, _ := m.Pack()
	f.Add(b, true)
	f.Fuzz(func(t *testing.T, b []byte, v4 bool) {
		typ := dnsmessage.TypeAAAA
		if v4 {
			typ = dnsmessage.TypeA
		}
		addrs, _, err := parseAnswer(b, typ)
		if err != nil {
			return
		}
		for _, a := range addrs {
			if a.Is4() != v4 {
				t.Fatalf("%s for type %v", a, typ)
			}
		}
	})
}
