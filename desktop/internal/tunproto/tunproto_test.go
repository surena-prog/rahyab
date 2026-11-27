// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package tunproto

import (
	"bufio"
	"bytes"
	"net"
	"testing"
)

func TestValidate(t *testing.T) {
	good := Config{Addresses: []string{"172.16.0.2/32", "2606:4700:110::2/128"}, Routes: []string{"0.0.0.0/1", "128.0.0.0/1"}, DNS: []string{"1.1.1.1"}}
	p, err := good.Validate()
	if err != nil || p.MTU != 1280 || len(p.Routes) != 2 {
		t.Fatalf("good config: %+v %v", p, err)
	}
	for _, bad := range []Config{
		{Routes: []string{"0.0.0.0/0"}},
		{Addresses: []string{"x"}, Routes: []string{"0.0.0.0/0"}},
		{Addresses: []string{"10.0.0.1/32"}, Routes: []string{"0.0.0.0/0"}, MTU: 100},
		{Addresses: []string{"10.0.0.1/32"}, Routes: []string{"bad"}},
		{Addresses: []string{"10.0.0.1/32"}, Routes: []string{"0.0.0.0/0"}, DNS: []string{"dns.example"}},
	} {
		if _, err := bad.Validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestSID(t *testing.T) {
	for _, s := range []string{"S-1-5-21-3623811015-3361044348-30300820-1013", "S-1-5-18"} {
		if !ValidSID(s) {
			t.Errorf("rejected %s", s)
		}
	}
	for _, s := range []string{"", "S-1-5-21", "S-1-5-21-1-2-3-4\\x", "..\\evil", "S-1-1-0"} {
		if ValidSID(s) {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	_ = WriteFrame(&b, []byte("hello"))
	_ = WriteFrame(&b, bytes.Repeat([]byte{1}, 3000))
	_ = WriteFrame(&b, []byte("x"))
	buf := make([]byte, 2000)
	if n, err := ReadFrame(&b, buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatal(n, err)
	}
	if n, err := ReadFrame(&b, buf); err != nil || n != 0 {
		t.Fatal("oversized frame should be skipped", n, err)
	}
	if n, err := ReadFrame(&b, buf); err != nil || string(buf[:n]) != "x" {
		t.Fatal(n, err)
	}
}

func TestDeviceOverPipe(t *testing.T) {
	a, b := net.Pipe()
	dev := NewDevice(a, bufio.NewReader(a), 1280, "Rahyab")
	go func() { _ = WriteFrame(b, []byte{0x45, 1, 2, 3}) }()
	bufs := [][]byte{make([]byte, 1500)}
	sizes := []int{0}
	if n, err := dev.Read(bufs, sizes, 0); err != nil || n != 1 || sizes[0] != 4 {
		t.Fatal(n, sizes, err)
	}
	got := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 1500)
		n, _ := ReadFrame(b, buf)
		got <- buf[:n]
	}()
	if _, err := dev.Write([][]byte{{9, 9, 0x45, 7}}, 2); err != nil {
		t.Fatal(err)
	}
	if p := <-got; !bytes.Equal(p, []byte{0x45, 7}) {
		t.Fatalf("got %v", p)
	}
	if e := <-dev.Events(); e != 1 { // tun.EventUp
		t.Fatalf("event %v", e)
	}
	_ = dev.Close()
	if _, err := dev.Read(bufs, sizes, 0); err == nil {
		t.Fatal("read after close")
	}
}
