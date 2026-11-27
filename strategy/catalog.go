// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package strategy

import (
	_ "embed"
	"sort"
	"strings"
)

// The built-in catalog is plain text in the same format users write, so it
// can also be shipped / updated remotely (signed) without a new release.
//
//go:embed catalog_ir.txt
var catalogText string

// BuiltIn returns a fresh copy of the built-in candidates.
func BuiltIn() []*Strategy {
	list, err := ParseList(catalogText, nil)
	if err != nil {
		panic("strategy: built-in catalog: " + err.Error())
	}
	return list
}

// Load returns built-ins followed by custom strategies (custom ids are
// prefixed with "custom-" to never shadow a built-in).
func Load(customText string, onError func(int, error)) []*Strategy {
	return LoadCatalog("", customText, onError)
}

// BuiltInText returns the embedded catalog text.
func BuiltInText() string { return catalogText }

// LoadCatalog is Load with a replacement catalog (e.g. a verified remote
// update); empty catalogText means the built-in one.
func LoadCatalog(catalogText, customText string, onError func(int, error)) []*Strategy {
	list := BuiltIn()
	if catalogText != "" {
		if l, err := ParseList(catalogText, nil); err == nil && len(l) > 0 {
			list = l
		}
	}
	custom, _ := ParseList(customText, onError)
	for _, c := range custom {
		if !strings.HasPrefix(c.ID, "custom-") {
			c.ID = "custom-" + c.ID
		}
		c.Custom = true
		list = append(list, c)
	}
	return list
}

// Filter options for Select.
type Filter struct {
	Caps       Capabilities
	Transports []string // empty = all
	Tags       []string // any of these tags; empty = all
	SkipPlain  bool
	OnlyIDs    []string
}

// Select returns the strategies runnable on this device matching f, keeping
// catalog order (which is the order of prior likelihood). Unsupported
// strategies are reported through skipped (id -> reason).
func Select(all []*Strategy, f Filter) (out []*Strategy, skipped map[string]string) {
	skipped = map[string]string{}
	ids := map[string]bool{}
	for _, id := range f.OnlyIDs {
		ids[id] = true
	}
	for _, s := range all {
		if len(ids) > 0 && !ids[s.ID] {
			continue
		}
		if f.SkipPlain && s.Plain() {
			continue
		}
		if len(f.Transports) > 0 && !contains(f.Transports, string(s.Transport)) {
			continue
		}
		if len(f.Tags) > 0 && !anyTag(s, f.Tags) {
			continue
		}
		if ok, why := s.Supported(f.Caps); !ok {
			skipped[s.ID] = why
			continue
		}
		out = append(out, s)
	}
	return out, skipped
}

// Rank orders strategies by a score function (lower is better), stable.
func Rank(list []*Strategy, score func(*Strategy) float64) {
	sort.SliceStable(list, func(i, j int) bool { return score(list[i]) < score(list[j]) })
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func anyTag(s *Strategy, tags []string) bool {
	for _, t := range tags {
		if s.HasTag(t) {
			return true
		}
	}
	return false
}
