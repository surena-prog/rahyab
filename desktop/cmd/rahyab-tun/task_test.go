// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package main

import (
	"encoding/xml"
	"regexp"
	"strings"
	"testing"
)

func TestTaskXML(t *testing.T) {
	x := taskXML(`C:\Program Files\Rahyab & Co\rahyab-tun.exe`, "S-1-5-21-1-2-3-1001")
	body := strings.Replace(x, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)
	var v struct {
		Actions struct {
			Exec struct{ Command, Arguments string }
		}
		RegistrationInfo struct{ SecurityDescriptor string }
	}
	if err := xml.Unmarshal([]byte(body), &v); err != nil {
		t.Fatal(err)
	}
	if v.Actions.Exec.Command != `C:\Program Files\Rahyab & Co\rahyab-tun.exe` || v.Actions.Exec.Arguments != "serve --sid S-1-5-21-1-2-3-1001" {
		t.Fatalf("%+v", v.Actions)
	}
	if !strings.HasSuffix(v.RegistrationInfo.SecurityDescriptor, "(A;;GRGX;;;S-1-5-21-1-2-3-1001)") {
		t.Fatal(v.RegistrationInfo.SecurityDescriptor)
	}
	b := utf16File("ab")
	if len(b) != 6 || b[0] != 0xFF || b[1] != 0xFE || b[2] != 'a' {
		t.Fatal(b)
	}
}

func TestAdapterGUID(t *testing.T) {
	g := adapterGUID("S-1-5-21-1-2-3-1001")
	if !regexp.MustCompile(`^\{[0-9A-F]{8}-[0-9A-F]{4}-5[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}\}$`).MatchString(g) {
		t.Fatal(g)
	}
	if g == adapterGUID("S-1-5-21-1-2-3-1002") || g != adapterGUID("S-1-5-21-1-2-3-1001") {
		t.Fatal("not stable/unique")
	}
}
