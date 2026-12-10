// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/fwconfig"
)

func TestNICLinkFile(t *testing.T) {
	got := NICLinkFile(fwconfig.NICName{MAC: "BC:24:11:AA:BB:CC", Name: "wan"})
	for _, want := range []string{"PermanentMACAddress=bc:24:11:aa:bb:cc\n", "Type=ether\n", "[Link]\nName=wan\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if !Generated([]byte(got)) {
		t.Error("not marked as generated")
	}
	if p := NICLinkPath("/etc/systemd/network", "wan"); p != "/etc/systemd/network/10-portitor-wan.link" {
		t.Errorf("path %s", p)
	}
}

func TestRenderNICNames(t *testing.T) {
	opt := Options{Paths: DefaultPaths(), Units: DefaultUnits(), NICNames: []fwconfig.NICName{{MAC: "bc:24:11:aa:bb:cc", Name: "wan"}}}
	b, err := Render(fwconfig.SampleDocument(), opt)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range b.Files {
		if strings.HasSuffix(f.Path, ".link") {
			n++
			if f.Path != "/etc/systemd/network/10-portitor-wan.link" || f.Mode != 0o644 {
				t.Errorf("file %s %o", f.Path, f.Mode)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d .link files, want 1", n)
	}
	opt.NICNames = nil
	b, _ = Render(fwconfig.SampleDocument(), opt)
	for _, f := range b.Files {
		if strings.HasSuffix(f.Path, ".link") {
			t.Errorf("a .link file without names: %s", f.Path)
		}
	}
}
