// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package datastore

import (
	"slices"
	"testing"
)

func TestEditJSON(t *testing.T) {
	tr := sample(t)
	host := p("virtual-firewall", k("host"))
	wan := append(host, p("interface", k("wan0"))...)
	wg := append(slices.Clone(host), p("vpn", "wireguard", k("wan0"))...)
	must(t, tr.Set(append(slices.Clone(wg), Elem{Name: "private-key"}), "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="))

	// Merge: leaves set, a leaf-list replaced, null deletes.
	must(t, tr.EditJSON(wan, EditMerge, []byte(`{"mtu": 1400, "addresses": ["198.51.100.1/24"], "type": null}`)))
	n, _, _ := tr.Find(wan)
	if n.Leaves["mtu"] != "1400" || !slices.Equal(n.LeafLists["addresses"], []string{"198.51.100.1/24"}) {
		t.Errorf("merge: %v %v", n.Leaves, n.LeafLists)
	}
	if _, ok := n.Leaves["type"]; ok {
		t.Error("null left type")
	}

	// Replace drops what it leaves out.
	must(t, tr.EditJSON(wan, EditReplace, []byte(`{"name": "wan0", "description": "uplink"}`)))
	n, _, _ = tr.Find(wan)
	if n.Leaves["description"] != "uplink" || n.Leaves["mtu"] != "" || len(n.LeafLists) != 0 {
		t.Errorf("replace: %v %v", n.Leaves, n.LeafLists)
	}
	// ... but keeps the secret it can't read back.
	must(t, tr.EditJSON(wg, EditReplace, []byte(`{"interface": "wan0", "endpoint": "vpn.example.com:51820"}`)))
	n, _, _ = tr.Find(wg)
	if n.Leaves["private-key"] != "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" || n.Leaves["endpoint"] != "vpn.example.com:51820" {
		t.Errorf("replace: %v", n.Leaves)
	}

	// Create at a list's path; twice is refused.
	ifaces := append(host, Elem{Name: "interface"})
	must(t, tr.EditJSON(ifaces, EditCreate, []byte(`{"name": "lo1", "type": "loopback"}`)))
	if err := tr.EditJSON(ifaces, EditCreate, []byte(`{"name": "lo1"}`)); err == nil {
		t.Error("created lo1 twice")
	}

	// Refused: a wrong type, an unknown member, a key changed, state, a
	// missing key.
	for what, c := range map[string]struct {
		p    Path
		body string
	}{
		"type":      {wan, `{"mtu": "big"}`},
		"unknown":   {wan, `{"colour": "red"}`},
		"key":       {wan, `{"name": "wan9"}`},
		"state":     {append(host, Elem{Name: "state"}), `{}`},
		"no key":    {ifaces, `{"type": "loopback"}`},
		"bad JSON":  {wan, `{`},
		"not array": {ifaces, `{"name": "x"}`},
	} {
		op := EditMerge
		if what == "no key" {
			op = EditCreate
		}
		if err := tr.EditJSON(c.p, op, []byte(c.body)); err == nil {
			t.Errorf("%s accepted", what)
		}
	}

	// A whole list replaced, in the order given.
	rules := append(host, Elem{Name: "firewall"}, Elem{Name: "rules"}, Elem{Name: "rule"})
	must(t, tr.EditJSON(rules, EditReplace, []byte(`[{"id": 9, "chain": "forward"}, {"id": 3, "chain": "input"}]`)))
	var ids []string
	for _, r := range tr.Root.Entry("virtual-firewall", k("host")).ListAt("firewall/rules/rule") {
		ids = append(ids, r.Leaves["id"])
	}
	if !slices.Equal(ids, []string{"9", "3"}) {
		t.Errorf("rules: %v", ids)
	}
}

// A PUT of a rule keeps its place: the rules are evaluated in their order.
func TestEditReplaceKeepsOrder(t *testing.T) {
	tr := sample(t)
	rule := func(id string, more ...any) Path {
		return p(append([]any{"virtual-firewall", k("host"), "firewall", "rules", "rule", k(id)}, more...)...)
	}
	for _, id := range []string{"8", "9"} {
		must(t, tr.Set(rule(id, "chain"), "forward"))
	}
	order := func() []string {
		n, _, _ := tr.Find(p("virtual-firewall", k("host"), "firewall", "rules"))
		var ids []string
		for _, e := range n.Lists["rule"] {
			ids = append(ids, e.Keys()...)
		}
		return ids
	}
	want := []string{"7", "8", "9"}
	if got := order(); !slices.Equal(got, want) {
		t.Fatalf("before: %v", got)
	}
	for _, id := range want {
		must(t, tr.EditJSON(rule(id), EditReplace, []byte(`{"id": `+id+`, "chain": "forward", "description": "changed"}`)))
		if got := order(); !slices.Equal(got, want) {
			t.Errorf("after replacing %s: %v, want %v", id, got, want)
		}
	}
}
