// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

// Command mksyso writes the Windows resources (icon, manifest, version info)
// of rahyab.exe / rahyab-tun.exe as a .syso object that `go build` links in.
// It replaces `wails3 generate syso`, so CI needs nothing but Go.
//
//	go run ./cmd/mksyso -arch amd64 -version 1.2.3 -out rsrc_windows_amd64.syso
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
)

func main() {
	arch := flag.String("arch", "amd64", "amd64 | arm64 | 386")
	ver := flag.String("version", "0.0.0", "product version (x.y.z[-suffix])")
	out := flag.String("out", "", "output .syso path")
	icon := flag.String("icon", "packaging/windows/icon.ico", "icon file")
	name := flag.String("name", "Rahyab", "product name")
	desc := flag.String("desc", "Rahyab", "file description")
	orig := flag.String("original", "rahyab.exe", "original file name")
	flag.Parse()
	if *out == "" {
		log.Fatal("-out is required")
	}
	archs := map[string]winres.Arch{"amd64": winres.ArchAMD64, "arm64": winres.ArchARM64, "386": winres.ArchI386}
	a, ok := archs[*arch]
	if !ok {
		log.Fatalf("unsupported arch %q", *arch)
	}

	rs := &winres.ResourceSet{}
	f, err := os.Open(*icon)
	if err != nil {
		log.Fatal(err)
	}
	ico, err := winres.LoadICO(f)
	f.Close()
	if err != nil {
		log.Fatal(err)
	}
	if err := rs.SetIcon(winres.ID(1), ico); err != nil {
		log.Fatal(err)
	}

	nums := numeric(*ver)
	rs.SetManifest(winres.AppManifest{
		Identity:            winres.AssemblyIdentity{Name: "app.rahyab." + strings.TrimSuffix(*orig, ".exe"), Version: nums},
		Description:         *desc,
		Compatibility:       winres.Win10AndAbove,
		ExecutionLevel:      winres.AsInvoker,
		DPIAwareness:        winres.DPIPerMonitorV2,
		UseCommonControlsV6: true,
		LongPathAware:       true,
	})

	vi := version.Info{}
	vs := fmt.Sprintf("%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3])
	vi.SetFileVersion(vs)
	vi.SetProductVersion(vs)
	for k, v := range map[string]string{
		version.ProductName:      *name,
		version.FileDescription:  *desc,
		version.CompanyName:      "The Rahyab Authors",
		version.LegalCopyright:   "Copyright (C) 2026 The Rahyab Authors. GPL-3.0-or-later.",
		version.OriginalFilename: *orig,
		version.InternalName:     strings.TrimSuffix(*orig, ".exe"),
		version.ProductVersion:   *ver,
		version.FileVersion:      *ver,
	} {
		if err := vi.Set(version.LangDefault, k, v); err != nil {
			log.Fatal(err)
		}
	}
	rs.SetVersionInfo(vi)

	w, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	if err := rs.WriteObject(w, a); err != nil {
		log.Fatal(err)
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}
}

// numeric turns "1.2.3-beta.4" / "v1.2" into {1,2,3,0}.
func numeric(v string) [4]uint16 {
	var n [4]uint16
	parts := regexp.MustCompile(`\d+`).FindAllString(strings.SplitN(strings.TrimPrefix(v, "v"), "-", 2)[0], 4)
	for i, p := range parts {
		x, _ := strconv.Atoi(p)
		if x > 65535 {
			x = 65535
		}
		n[i] = uint16(x)
	}
	return n
}
