// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package probe

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"sort"
	"sync"
	"time"
)

// Record is the history of one strategy on one network.
type Record struct {
	Successes    int       `json:"ok"`
	Failures     int       `json:"fail"`
	ConsecFails  int       `json:"consec_fail"`
	LastOK       time.Time `json:"last_ok,omitempty"`
	LastFail     time.Time `json:"last_fail,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
	AvgLatencyMs float64   `json:"avg_ms,omitempty"`
	Endpoint     string    `json:"endpoint,omitempty"` // last endpoint that worked
	Confirmed    bool      `json:"confirmed"`          // passed two independent checks
}

// Score: lower is better. Confirmed recent successes with low latency win;
// failures and age push a strategy down. Unknown strategies get +Inf.
func (r *Record) Score(now time.Time) float64 {
	if r == nil || r.Successes == 0 {
		return math.Inf(1)
	}
	s := r.AvgLatencyMs
	if !r.Confirmed {
		s += 2000
	}
	s += float64(r.ConsecFails) * 3000
	if age := now.Sub(r.LastOK); age > 0 {
		s += age.Hours() * 50 // a day old result costs ~1.2s
	}
	if r.LastFail.After(r.LastOK) {
		s += 5000
	}
	return s
}

// Store persists records per network id.
type Store struct {
	mu   sync.Mutex
	path string
	Data map[string]map[string]*Record `json:"networks"`
}

// OpenStore loads (or creates) a store file. path "" keeps it in memory.
func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, Data: map[string]map[string]*Record{}}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return s, nil // corrupt file: start over rather than fail the app
	}
	if s.Data == nil {
		s.Data = map[string]map[string]*Record{}
	}
	return s, nil
}

func (s *Store) rec(network, id string) *Record {
	n := s.Data[network]
	if n == nil {
		n = map[string]*Record{}
		s.Data[network] = n
	}
	r := n[id]
	if r == nil {
		r = &Record{}
		n[id] = r
	}
	return r
}

// Success records a passed check.
func (s *Store) Success(network, id, endpoint string, latency time.Duration, confirmed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.rec(network, id)
	ms := float64(latency.Milliseconds())
	if r.Successes == 0 || r.AvgLatencyMs == 0 {
		r.AvgLatencyMs = ms
	} else {
		r.AvgLatencyMs = 0.7*r.AvgLatencyMs + 0.3*ms
	}
	r.Successes++
	r.ConsecFails = 0
	r.LastOK = time.Now()
	r.Endpoint = endpoint
	r.Confirmed = r.Confirmed || confirmed
	s.saveLocked()
}

// Failure records a failed check. Failures measured while another VPN was
// active must not be recorded (the caller decides).
func (s *Store) Failure(network, id string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.rec(network, id)
	r.Failures++
	r.ConsecFails++
	r.LastFail = time.Now()
	if err != nil {
		r.LastError = err.Error()
	}
	if r.ConsecFails >= 3 {
		r.Confirmed = false
	}
	s.saveLocked()
}

// Get returns a copy of a record (nil if unknown).
func (s *Store) Get(network, id string) *Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.Data[network][id]; r != nil {
		c := *r
		return &c
	}
	return nil
}

// Best returns strategy ids of a network ordered by score (known ones only).
func (s *Store) Best(network string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var ids []string
	for id, r := range s.Data[network] {
		if !math.IsInf(r.Score(now), 1) {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		return s.Data[network][ids[i]].Score(now) < s.Data[network][ids[j]].Score(now)
	})
	return ids
}

// Forget removes the history of a network.
func (s *Store) Forget(network string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Data, network)
	s.saveLocked()
}

// ForgetAll removes the history of every network.
func (s *Store) ForgetAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Data = map[string]map[string]*Record{}
	s.saveLocked()
}

func (s *Store) saveLocked() {
	if s.path == "" {
		return
	}
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return
	}
	tmp := s.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, s.path)
	}
}
