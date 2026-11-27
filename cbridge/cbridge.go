// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

//go:build cgo

// Package main builds the core as a C shared library (Windows .dll, Linux
// .so, macOS .dylib) for desktop front-ends (C#, C++, Electron/N-API, Flutter
// FFI, Qt). All calls are JSON in / JSON out:
//
//	char* RahyabInvoke(char* request)   // {"method":"scan","params":{...}} -> {"result":...} | {"error":"..."}
//	char* RahyabNextEvent(int timeoutMs) // next event JSON or "" on timeout
//	void  RahyabFree(char* p)
//
// go build -buildmode=c-shared -o rahyab.dll ./cbridge
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"
	"errors"
	"sync"
	"time"
	"unsafe"

	"github.com/rahyab/rahyab-core/mobile"
)

var (
	mu     sync.Mutex
	core   *mobile.Core
	events = make(chan string, 1024)
)

type sink struct{}

func push(v string) {
	select {
	case events <- v:
	default: // the front-end is not polling; drop oldest semantics not needed
	}
}

func (sink) OnEvent(e string) { push(e) }
func (sink) OnState(state, detail string) {
	b, _ := json.Marshal(map[string]string{"type": "state", "state": state, "message": detail})
	push(string(b))
}
func (sink) Log(line string) {
	b, _ := json.Marshal(map[string]string{"type": "log", "message": line})
	push(string(b))
}

type request struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

func dispatch(req request) (any, error) {
	var p map[string]any
	_ = json.Unmarshal(req.Params, &p)
	str := func(k string) string { s, _ := p[k].(string); return s }
	mu.Lock()
	c := core
	mu.Unlock()
	if req.Method == "init" {
		nc, err := mobile.NewCoreWithOptions(string(req.Params), nil, sink{})
		if err != nil {
			return nil, err
		}
		mu.Lock()
		if core != nil {
			core.Stop()
		}
		core = nc
		mu.Unlock()
		return "ok", nil
	}
	if c == nil {
		return nil, errors.New("call init first")
	}
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	switch req.Method {
	case "version":
		return c.Version(), nil
	case "caps":
		return raw(c.Caps()), nil
	case "strategies":
		return raw(c.Strategies()), nil
	case "account":
		return raw(c.Account()), nil
	case "set_network":
		c.SetNetwork(str("id"))
		return "ok", nil
	case "register":
		return "ok", c.Register(str("transport"))
	case "license":
		return "ok", c.SetLicense(str("key"))
	case "addresses":
		s, err := c.Addresses(str("transport"))
		return raw(s), err
	case "scan":
		s, err := c.Scan(string(req.Params))
		return raw(s), err
	case "cancel_scan":
		c.CancelScan()
		return "ok", nil
	case "start_socks":
		return c.StartSOCKS(str("addr"), str("strategy"), str("transports"))
	case "start_tun":
		fd, _ := p["fd"].(float64)
		return "ok", c.StartTUN(int(fd), str("strategy"), str("transports"))
	case "stop":
		c.Stop()
		return "ok", nil
	case "status":
		return raw(c.Status()), nil
	case "results":
		return raw(c.Results()), nil
	case "set_split":
		return "ok", c.SetSplit(str("mode"), str("rules"))
	case "rules":
		return map[string]string{"active": c.Rules(), "default": c.DefaultRules()}, nil
	case "decide":
		return c.Decide(str("host")), nil
	case "tun_routes":
		maxRoutes, _ := p["max_routes"].(float64)
		no6, _ := p["no_ipv6"].(bool)
		s, err := c.TUNRoutes(int(maxRoutes), str("exclude"), no6)
		return raw(s), err
	case "catalog_version":
		return c.CatalogVersion(), nil
	case "update_import":
		s, err := c.ImportCatalog(str("bundle"))
		return raw(s), err
	case "update_fetch":
		s, err := c.UpdateCatalog()
		return raw(s), err
	case "diagnose":
		return raw(c.Diagnose()), nil
	}
	return nil, errors.New("unknown method " + req.Method)
}

//export RahyabInvoke
func RahyabInvoke(in *C.char) *C.char {
	var req request
	var out []byte
	if err := json.Unmarshal([]byte(C.GoString(in)), &req); err != nil {
		out, _ = json.Marshal(map[string]string{"error": err.Error()})
	} else if res, err := dispatch(req); err != nil {
		out, _ = json.Marshal(map[string]string{"error": err.Error()})
	} else {
		out, _ = json.Marshal(map[string]any{"result": res})
	}
	return C.CString(string(out))
}

//export RahyabNextEvent
func RahyabNextEvent(timeoutMs C.int) *C.char {
	select {
	case e := <-events:
		return C.CString(e)
	case <-time.After(time.Duration(timeoutMs) * time.Millisecond):
		return C.CString("")
	}
}

//export RahyabFree
func RahyabFree(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}
