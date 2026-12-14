// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import "testing"

func TestMarkThisHost(t *testing.T) {
	list := func(self string) []portalStatus {
		return []portalStatus{
			{Name: "mgr", Kind: "firewall", URL: "https://127.0.0.1:8444", Version: self},
			{Name: "fw", Kind: "firewall", URL: "https://192.168.1.1", Version: "1.1.0"},
			{Name: "lab", Kind: "ha", Hosts: []hostStatus{{Version: "v1.2.0"}, {Version: "1.1.3-4-gabc-dirty"}}},
		}
	}
	for _, c := range []struct{ self, behind string }{
		{"1.1.0", "v1.2.0"},
		{"1.1.0-54-g7ae49c0-dirty", "v1.2.0"},
		{"1.2.0", ""},
		{"1.3.0", ""},
		{"", ""}, // not answering: nothing to compare
	} {
		out := list(c.self)
		markThisHost(out)
		if !out[0].ThisHost || out[1].ThisHost || out[0].Behind != c.behind {
			t.Errorf("%q: this %v/%v, behind %q, want %q", c.self, out[0].ThisHost, out[1].ThisHost, out[0].Behind, c.behind)
		}
	}
	out := list("1.0.0")[1:]
	markThisHost(out)
	for _, s := range out {
		if s.ThisHost || s.Behind != "" {
			t.Errorf("no loopback firewall, yet %+v", s)
		}
	}
}
