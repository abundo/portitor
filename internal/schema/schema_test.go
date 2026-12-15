// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package schema

import (
	"slices"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/events"
	"github.com/abundo/portitor/internal/fwconfig"
)

func TestLoad(t *testing.T) {
	root, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	in := root.Child("virtual-firewall")
	if in == nil || in.Kind != List || !slices.Equal(in.Keys, []string{"name"}) {
		t.Fatalf("instance: %+v", in)
	}
	if in.Children[0].Name != "name" {
		t.Errorf("first child of instance is %s, want its key", in.Children[0].Name)
	}
	rule := in.Find("firewall/rules/rule")
	if rule == nil || !rule.OrderedByUser || rule.Ext["table"] != "rules" || rule.Ext["position"] != "position" {
		t.Fatalf("rule: %+v", rule)
	}
	src := rule.Child("src-addrs")
	if src.Kind != LeafList || src.Type.Kind != "union" || len(src.Type.Leafrefs()) != 4 {
		t.Errorf("src-addrs: %+v", src.Type)
	}
	if !in.Find("vpn/wireguard/private-key").Secret() {
		t.Error("private-key is not secret")
	}
	if d := in.Child("interface").Child("enabled"); !d.HasDefault || d.Default != "true" {
		t.Errorf("interface enabled default %q", d.Default)
	}
	if root.Find("virtual-firewall/interface/mtu") == nil {
		t.Error("Find")
	}
	// Leaves follow the modules' order: kind before mtu.
	iface := in.Child("interface")
	idx := func(n string) int { return slices.IndexFunc(iface.Children, func(c *Node) bool { return c.Name == n }) }
	if idx("type") > idx("mtu") {
		t.Error("children out of order")
	}
}

func TestCheck(t *testing.T) {
	root := MustLoad()
	mtu := root.Find("virtual-firewall/interface/mtu").Type
	if v, err := mtu.Check("01500"); err != nil || v != "1500" {
		t.Errorf("mtu 01500: %q %v", v, err)
	}
	if _, err := mtu.Check("x"); err == nil {
		t.Error("mtu x accepted")
	}
	kind := root.Find("virtual-firewall/interface/type").Type
	if _, err := kind.Check("vlan"); err != nil {
		t.Error(err)
	}
	if _, err := kind.Check("token-ring"); err == nil {
		t.Error("kind token-ring accepted")
	}
	if _, err := root.Find("virtual-firewall/interface/enabled").Type.Check("yes"); err == nil {
		t.Error("boolean yes accepted")
	}
}

func TestFormats(t *testing.T) {
	root := MustLoad()
	for _, c := range []struct{ path, in, want string }{
		{"/virtual-firewall/static-neighbour/address", " fd00:0::5 ", "fd00::5"},
		{"/virtual-firewall/static-neighbour/mac", "02-00-5E-00-01-01", "02:00:5e:00:01:01"},
		{"/virtual-firewall/static-neighbour/mac", "0200.5e00.0101", "02:00:5e:00:01:01"},
		{"/virtual-firewall/ipam/prefix/prefix", "192.168.1.7/24", "192.168.1.0/24"},
		{"/virtual-firewall/routing/static/route/prefix", "default", "default"},
		{"/virtual-firewall/routing/static/route/prefix", "10.1.2.3/8", "10.0.0.0/8"},
		{"/virtual-firewall/routing/static/route/prefix", "lan-hosts", "lan-hosts"}, // a host's name
		{"/virtual-firewall/firewall/rules/rule/src-addrs", "@blocklist", "@blocklist"},
		{"/virtual-firewall/firewall/rules/rule/src-addrs", "2001:db8::1", "2001:db8::1"},
		{"/virtual-firewall/interface/addresses", "<wan0>:2000::1/64", "<wan0>:2000::1/64"},
		{"/virtual-firewall/interface/addresses", "10.0.0.1/24", "10.0.0.1/24"},
		{"/virtual-firewall/dhcp-server/domain-name", "Home.Arpa.", "home.arpa"},
	} {
		n := root.Find(c.path)
		if n == nil {
			t.Fatalf("no %s", c.path)
		}
		got, err := n.Type.Check(c.in)
		if err != nil || got != c.want {
			t.Errorf("%s %q: %q %v, want %q", c.path, c.in, got, err, c.want)
		}
	}
	for _, c := range []struct{ path, in string }{
		{"/virtual-firewall/static-neighbour/mac", "02:00:00:00:00"},
		{"/virtual-firewall/static-neighbour/address", "10.0.0.300"},
		{"/virtual-firewall/interface/addresses", "10.0.0.0/24"}, // the network address
		{"/virtual-firewall/interface/name", "a name with spaces"},
		{"/virtual-firewall/interface/label", strings.Repeat("x", 33)},
		{"/virtual-firewall/description", "two\nlines"},
		{"/virtual-firewall/vpn/wireguard/public-key", "not a key"},
	} {
		if v, err := root.Find(c.path).Type.Check(c.in); err == nil {
			t.Errorf("%s %q accepted as %q", c.path, c.in, v)
		}
	}
}

// TestMoved: nodes px:moved-from put below containers are found by their
// names of before at their entry or the top level.
func TestMoved(t *testing.T) {
	root := MustLoad()
	vf := root.Child("virtual-firewall")
	if root.Renamed("instance") != vf {
		t.Error("instance is not virtual-firewall's old name")
	}
	for _, c := range []struct {
		at        *Node
		old, path string
	}{
		{vf, "rule", "/virtual-firewall/firewall/rules/rule"},
		{vf, "nat-rule", "/virtual-firewall/firewall/nat/rule"},
		{vf, "dns-forwarders", "/virtual-firewall/dns-server/forwarders"},
		{vf, "dns-query-log-clients", "/virtual-firewall/dns-server/query-log/clients"},
		{root, "rule", "/firewall/rules/rule"},
		{root, "user", "/aaa/user"},
		{root, "ldap-role-mapping", "/aaa/directory/role-map"},
		{root, "firewall", "/system/firewall"},
		{root, "dns-template", "/dns-server/template"},
	} {
		m := c.at.Moved(c.old)
		if m == nil || m.Path() != c.path {
			t.Errorf("%s at %s: %v, want %s", c.old, c.at.Path(), m, c.path)
		}
	}
	if vf.Moved("interface") != nil {
		t.Error("interface moved")
	}
}

// TestApplications holds the rule's applications in YANG to fwconfig's,
// which numbers them in ct mark.
func TestApplications(t *testing.T) {
	root, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	app := root.Find("firewall/rules/rule/application")
	if app == nil || app.Type == nil {
		t.Fatal("no rule application leaf")
	}
	want := append(slices.Clone(fwconfig.Applications), fwconfig.AppUnknown)
	if !slices.Equal(app.Type.Enums, want) {
		t.Errorf("YANG applications %v, fwconfig %v", app.Type.Enums, want)
	}
}

func TestEventKinds(t *testing.T) {
	root, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	k := root.Find("notifications/event/kind")
	if k == nil || k.Type == nil {
		t.Fatal("no notifications event kind leaf")
	}
	var want []string
	for _, e := range events.Kinds {
		want = append(want, e.Name)
	}
	if !slices.Equal(k.Type.Enums, want) {
		t.Errorf("YANG event kinds %v, events.Kinds %v", k.Type.Enums, want)
	}
	for leaf, vals := range map[string][]string{"severity": events.Severities, "alarm": events.Modes} {
		if n := root.Find("notifications/event/" + leaf); n == nil || !slices.Equal(n.Type.Enums, vals) {
			t.Errorf("notifications event %s: not %v", leaf, vals)
		}
	}
}
