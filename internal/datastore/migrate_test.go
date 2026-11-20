// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package datastore

import (
	"slices"
	"testing"

	"github.com/abundo/portitor/internal/schema"
)

// A 1.0.0 tree: the host is the instance with is-default; its
// configuration becomes the top level's, its DNS templates join the
// firewall's, and a second read changes nothing.
const tree100 = `{
 "portitor:instance": [
  {"name": "main", "is-default": true, "firewall": "fw", "description": "the host",
   "interface": [{"name": "lan", "kind": "physical", "addresses": ["192.168.1.1/24"]}],
   "dns-soa-template": [{"name": "own", "mname": "ns1.example.com", "rname": "h.example.com"}],
   "dns-forwarders": ["192.0.2.53"]},
  {"name": "blue", "firewall": "fw", "interface": [{"name": "eth1", "kind": "physical"}]}],
 "portitor:dns-soa-template": [{"name": "fw", "mname": "ns1.example.com", "rname": "h.example.com"}],
 "portitor:firewall": [{"name": "fw"}],
 "portitor:link": [{"name": "l1", "instance-a": "main", "interface-a": "to-blue", "instance-b": "blue", "interface-b": "to-main"}]
}`

func TestMigrateHostToRoot(t *testing.T) {
	tr := New(schema.MustLoad())
	if err := tr.UnmarshalJSON([]byte(tree100)); err != nil {
		t.Fatal(err)
	}
	if !tr.Migrated {
		t.Error("not marked migrated")
	}
	r := tr.Root
	if r.Leaf("hostname") != "main" || r.Leaf("description") != "the host" || r.Entry("interface", []string{"lan"}) == nil {
		t.Errorf("top level: %v %v", r.Leaves, r.Lists["interface"])
	}
	// The settings and lists of 1.0.0 are grouped by function (1.1.0).
	if got := r.LeafListAt("dns-server/forwarders"); !slices.Equal(got, []string{"192.0.2.53"}) {
		t.Errorf("dns-server forwarders %v", got)
	}
	if r.EntryAt("dns-server/soa-template", []string{"own"}) == nil || r.EntryAt("dns-server/soa-template", []string{"fw"}) == nil {
		t.Errorf("SOA templates %v", r.ListAt("dns-server/soa-template"))
	}
	if r.EntryAt("system/firewall", []string{"fw"}) == nil {
		t.Errorf("firewalls: %v", r.Containers)
	}
	ins := r.Lists["virtual-firewall"]
	if len(ins) != 1 || ins[0].Leaf("name") != "blue" {
		t.Errorf("virtual firewalls %v", ins)
	} else if _, ok := ins[0].Leaves["firewall"]; ok || ins[0].EntryAt("interface", []string{"eth1"}) == nil {
		t.Errorf("blue: %v %v", ins[0].Leaves, ins[0].Lists)
	}
	if errs := tr.Validate(); len(errs) > 0 {
		t.Errorf("not valid: %v", errs)
	}
	// The link's end names the host by hostname.
	l := r.Entry("link", []string{"l1"})
	if tg := tr.Referenced(l, l.S.Child("instance-a"), "main"); tg != r {
		t.Errorf("link end: %v", tg)
	}
	// Written and read again: this release's shape, left alone.
	data, err := tr.JSON(JSONOptions{Secrets: true})
	if err != nil {
		t.Fatal(err)
	}
	again := New(schema.MustLoad())
	if err := again.UnmarshalJSON(data); err != nil {
		t.Fatal(err)
	}
	if again.Migrated || again.Root.Leaf("hostname") != "main" {
		t.Errorf("read again: migrated %v, %v", again.Migrated, again.Root.Leaves)
	}

	// Two hosts are refused.
	two := `{"portitor:instance": [{"name": "a", "is-default": true}, {"name": "b", "is-default": true}]}`
	if err := New(schema.MustLoad()).UnmarshalJSON([]byte(two)); err == nil {
		t.Error("two hosts accepted")
	}
}

func TestMigrateIDPaths(t *testing.T) {
	paths := []string{"/instance[name=main]", "/instance[name=main]/interface[name=lan]", "/instance[name=blue]", "/host[name=web]", "/instance[name=mainx]"}
	got := map[string]string{}
	if !MigrateIDPaths(paths, "main", func(from, to string) { got[from] = to }) {
		t.Fatal("nothing moved")
	}
	want := map[string]string{"/instance[name=main]": "/", "/instance[name=main]/interface[name=lan]": "/interface[name=lan]"}
	if len(got) != len(want) || got["/instance[name=main]"] != "/" || got["/instance[name=main]/interface[name=lan]"] != "/interface[name=lan]" {
		t.Errorf("moved %v", got)
	}
}

// A tree of 1.0.0 moved into the functional groups: settings leaves into
// their containers, lists into theirs, below each virtual firewall too.
func TestMigrateGroups(t *testing.T) {
	old := `{
 "portitor:hostname": "main",
 "portitor:ntp-enabled": true,
 "portitor:ntp-server": [{"address": "pool.ntp.org", "pool": true}],
 "portitor:dns-query-log-clients": ["10.0.0.0/8"],
 "portitor:rule": [{"id": 1, "chain": "input", "action": "accept"}],
 "portitor:nat-rule": [{"id": 2, "kind": "masquerade"}],
 "portitor:acme-proxy-port": 8443,
 "portitor:user": [{"username": "admin", "role": "admin"}],
 "portitor:ldap-role-mapping": [{"id": 1, "group-dn": "cn=a", "role": "admin"}],
 "portitor:host": [{"name": "web", "addresses": ["192.0.2.1"]}],
 "portitor:instance": [{"name": "blue", "firewall": "fw", "rule": [{"id": 3, "chain": "forward", "action": "drop"}],
   "vrrp-router": [{"interface": "eth1", "vrid": 5}], "bfd-detect-multiplier": 4}]
}`
	tr := New(schema.MustLoad())
	if err := tr.UnmarshalJSON([]byte(old)); err != nil {
		t.Fatal(err)
	}
	r := tr.Root
	if r.LeafAt("ntp/enabled") != "true" || len(r.ListAt("ntp/server")) != 1 || r.LeafAt("certificates/acme/proxy/port") != "8443" {
		t.Errorf("settings: %v", r.Containers)
	}
	if got := r.LeafListAt("dns-server/query-log/clients"); !slices.Equal(got, []string{"10.0.0.0/8"}) {
		t.Errorf("query-log clients %v", got)
	}
	if r.EntryAt("firewall/rules/rule", []string{"1"}) == nil || r.EntryAt("firewall/nat/rule", []string{"2"}) == nil {
		t.Errorf("rules: %v", r.Containers["firewall"])
	}
	if r.EntryAt("aaa/user", []string{"admin"}) == nil || len(r.ListAt("aaa/directory/role-map")) != 1 || r.EntryAt("objects/host", []string{"web"}) == nil {
		t.Errorf("aaa, objects: %v", r.Containers)
	}
	blue := r.Entry("virtual-firewall", []string{"blue"})
	if blue == nil || blue.EntryAt("firewall/rules/rule", []string{"3"}) == nil || len(blue.ListAt("routing/vrrp/router")) != 1 || blue.LeafAt("routing/bfd/detect-multiplier") != "4" {
		t.Fatalf("blue: %v", blue)
	}
	data, err := tr.JSON(JSONOptions{Secrets: true})
	if err != nil {
		t.Fatal(err)
	}
	again := New(schema.MustLoad())
	if err := again.UnmarshalJSON(data); err != nil {
		t.Fatal(err)
	}
	if again.Migrated {
		t.Error("migrated twice")
	}
}

func TestMoveIDPaths(t *testing.T) {
	paths := []string{"/rule[id=1]", "/instance[name=blue]/rule[id=3]", "/instance[name=blue]/interface[name=eth1]",
		"/firewall[name=fw]", "/user[username='a b']", "/instance[name=blue]/interface[name=wg0]/wireguard-peer[name=phone]", "/firewall/rules/rule[id=1]", "/instance[name=blue]/vrf[name=red]/ipam-prefix[prefix='10.0.0.0/8']"}
	got := map[string]string{}
	MoveIDPaths(schema.MustLoad(), paths, func(from, to string) { got[from] = to })
	want := map[string]string{
		"/rule[id=1]":                               "/firewall/rules/rule[id=1]",
		"/instance[name=blue]/rule[id=3]":           "/virtual-firewall[name=blue]/firewall/rules/rule[id=3]",
		"/instance[name=blue]/interface[name=eth1]": "/virtual-firewall[name=blue]/interface[name=eth1]",
		"/firewall[name=fw]":                        "/system/firewall[name=fw]",
		"/instance[name=blue]/interface[name=wg0]/wireguard-peer[name=phone]": "/virtual-firewall[name=blue]/vpn/wireguard[interface=wg0]/peer[name=phone]",
		"/user[username='a b']": "/aaa/user[username='a b']",
		"/instance[name=blue]/vrf[name=red]/ipam-prefix[prefix='10.0.0.0/8']": "/virtual-firewall[name=blue]/ipam/vrf[name=red]/prefix[prefix='10.0.0.0/8']",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
	if _, moved := got["/firewall/rules/rule[id=1]"]; moved || len(got) != len(want) {
		t.Errorf("moved %v", got)
	}
}

// A tree of before 1.1.0 names an HA pair's leaves ha-*: they are
// cluster-*, on the firewalls and on the host's and the virtual firewalls'
// interfaces, and the link's role ha_link is cluster_link.
func TestMigrateHAToCluster(t *testing.T) {
	old := `{
 "portitor:hostname": "main",
 "portitor:interface": [
  {"name": "ha0", "kind": "physical", "ha-role": "ha_link"},
  {"name": "mgmt0", "kind": "physical", "ha-role": "management", "ha-gateway": "peer", "ha-monitor": false}],
 "portitor:instance": [{"name": "blue", "interface": [{"name": "eth1", "kind": "physical", "ha-monitor": false}]}],
 "portitor:firewall": [{"name": "a", "ha-witness": "external", "ha-preempt": false},
  {"name": "b", "ha-primary": "a", "ha-epoch": 2}]
}`
	tr := New(schema.MustLoad())
	if err := tr.UnmarshalJSON([]byte(old)); err != nil {
		t.Fatal(err)
	}
	if !tr.Migrated {
		t.Error("not marked migrated")
	}
	r := tr.Root
	if l := r.Entry("interface", []string{"ha0"}); l.Leaf("cluster-role") != "cluster_link" {
		t.Errorf("ha0: %v", l.Leaves)
	}
	if m := r.Entry("interface", []string{"mgmt0"}); m.Leaf("cluster-role") != "management" || m.Leaf("cluster-gateway") != "peer" || m.Leaf("cluster-monitor") != "false" {
		t.Errorf("mgmt0: %v", m.Leaves)
	}
	if e := r.Entry("virtual-firewall", []string{"blue"}).Entry("interface", []string{"eth1"}); e.Leaf("cluster-monitor") != "false" {
		t.Errorf("blue eth1: %v", e.Leaves)
	}
	if a := r.EntryAt("system/firewall", []string{"a"}); a.Leaf("cluster-witness") != "external" || a.Leaf("cluster-preempt") != "false" {
		t.Errorf("a: %v", a.Leaves)
	}
	if b := r.EntryAt("system/firewall", []string{"b"}); b.Leaf("cluster-primary") != "a" || b.Leaf("cluster-epoch") != "2" {
		t.Errorf("b: %v", b.Leaves)
	}

	portal := New(mustPortal(t))
	if err := portal.UnmarshalJSON([]byte(`{"portitor-portal:ha-firewall": [{"name": "pair"}]}`)); err != nil {
		t.Fatal(err)
	}
	if portal.Root.Entry("cluster", []string{"pair"}) == nil || !portal.Migrated {
		t.Errorf("portal: %v", portal.Root.Lists)
	}
}

// Until 1.2.0 an edit may name the leaves by their names of before 1.1.0,
// in its path and in its body, with a warning.
func TestRenamedNames(t *testing.T) {
	tr := New(schema.MustLoad())
	if err := tr.EditJSON(Path{{Name: "interface", Keys: []string{"ha0"}}}, EditMerge,
		[]byte(`{"type": "physical", "ha-role": "ha_link"}`)); err != nil {
		t.Fatal(err)
	}
	if err := tr.Set(Path{{Name: "interface", Keys: []string{"ha0"}}, {Name: "ha-monitor"}}, "false"); err != nil {
		t.Fatal(err)
	}
	if err := tr.Set(Path{{Name: "interface", Keys: []string{"mgmt0"}}, {Name: "ha-role"}}, "ha_link"); err != nil {
		t.Fatal(err)
	}
	if got := tr.Root.Entry("interface", []string{"mgmt0"}).Leaf("cluster-role"); got != "cluster_link" {
		t.Errorf("set ha-role ha_link: %q", got)
	}
	ifc := tr.Root.Entry("interface", []string{"ha0"})
	if ifc.Leaf("cluster-role") != "cluster_link" || ifc.Leaf("cluster-monitor") != "false" || ifc.Leaf("ha-role") != "" {
		t.Errorf("interface: %v", ifc.Leaves)
	}
	if len(tr.Deprecated) != 2 { // the same warning once
		t.Errorf("warnings: %q", tr.Deprecated)
	}
}

func mustPortal(t *testing.T) *schema.Node {
	t.Helper()
	p, err := schema.LoadPortal()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The host's name was host-name before its release (a tree of a 1.1.0 in
// the making): it is hostname.
func TestMigrateHostName(t *testing.T) {
	tr := New(schema.MustLoad())
	if err := tr.UnmarshalJSON([]byte(`{"portitor:host-name": "main"}`)); err != nil {
		t.Fatal(err)
	}
	if tr.Root.Leaf("hostname") != "main" || !tr.Migrated {
		t.Errorf("hostname %q, migrated %v", tr.Root.Leaf("hostname"), tr.Migrated)
	}
}

// The routing of 1.0.0, lists of every VRF's, is grouped by protocol
// with the VRFs' blocks inside; the static routes are keyed by their
// destination, the lower metric kept of two through one gateway.
func TestMigrateRouting(t *testing.T) {
	old := `{
 "portitor:hostname": "main",
 "portitor:interface": [{"name": "eth1", "type": "physical"}, {"name": "eth2", "type": "physical", "vrf": "red"},
  {"name": "wg0", "kind": "wireguard", "wg-listen-port": 51820, "wireguard-peer": [{"name": "phone", "allowed-ips": ["10.9.0.2/32"]}]},
  {"name": "ovpn0", "kind": "openvpn", "ovpn-port": 1195}],
 "portitor:vrf": [{"name": "red", "route-table": 10, "ipam-prefix": [{"prefix": "10.1.0.0/16"}], "ipam-address": [{"address": "10.1.0.5", "dns-name": "a.example"}]}],
 "portitor:ipam-prefix": [{"prefix": "192.0.2.0/24"}],
 "portitor:bgp": [{"vrf": "main", "enabled": true, "asn": 65000}, {"vrf": "red", "asn": 65001}],
 "portitor:bgp-peer-group": [{"name": "up", "remote-as": "65010"}, {"name": "ce", "vrf": "red", "remote-as": "65020"}],
 "portitor:bgp-neighbor": [{"vrf": "main", "address": "192.0.2.1", "peer-group": "up"}, {"vrf": "red", "address": "10.0.0.2", "peer-group": "ce"}],
 "portitor:ospf": [{"version": 2, "vrf": "main", "enabled": true}, {"version": 3, "vrf": "red", "enabled": true}],
 "portitor:ospf-interface": [{"version": 2, "name": "eth1", "area": "0.0.0.0"}, {"version": 3, "name": "eth2", "area": "0.0.0.0"}],
 "portitor:isis-interface": [{"name": "eth2"}],
 "portitor:route": [
  {"id": 1, "destination": "default", "gateway": "192.0.2.254", "metric": 20},
  {"id": 2, "destination": "default", "gateway": "192.0.2.254", "metric": 10},
  {"id": 3, "destination": "default", "gateway": "192.0.2.253"},
  {"id": 4, "destination": "10.9.0.0/16", "interface": "eth1"},
  {"id": 5, "destination": "10.8.0.0/16", "gateway": "10.0.0.1", "vrf": "red"}]
}`
	tr := New(schema.MustLoad())
	if err := tr.UnmarshalJSON([]byte(old)); err != nil {
		t.Fatal(err)
	}
	r := tr.Root
	if r.LeafAt("routing/bgp/autonomous-system") != "65000" || r.EntryAt("routing/bgp/neighbor", []string{"192.0.2.1"}) == nil || r.EntryAt("routing/bgp/peer-group", []string{"up"}).Leaf("peer-as") != "65010" {
		t.Errorf("bgp: %v", r.NodeAt("routing/bgp"))
	}
	red := r.EntryAt("routing/bgp/vrf", []string{"red"})
	if red == nil || red.Leaf("autonomous-system") != "65001" || red.Entry("neighbor", []string{"10.0.0.2"}) == nil || red.Entry("peer-group", []string{"ce"}) == nil {
		t.Errorf("bgp vrf red: %v", red)
	}
	if r.EntryAt("routing/ospf/interface", []string{"eth1"}) == nil || r.LeafAt("routing/ospf/enabled") != "true" {
		t.Errorf("ospf: %v", r.NodeAt("routing/ospf"))
	}
	if o3 := r.EntryAt("routing/ospf3/vrf", []string{"red"}); o3 == nil || o3.Entry("interface", []string{"eth2"}) == nil {
		t.Errorf("ospf3 vrf red: %v", o3)
	}
	if i := r.EntryAt("routing/isis/vrf", []string{"red"}); i == nil || i.Entry("interface", []string{"eth2"}) == nil {
		t.Errorf("isis vrf red: %v", i)
	}
	def := r.EntryAt("routing/static/route", []string{"default"})
	if def == nil || len(def.Lists["next-hop"]) != 2 || def.Entry("next-hop", []string{"192.0.2.254"}).Leaf("metric") != "10" {
		t.Errorf("default route: %v", def)
	}
	if rt := r.EntryAt("routing/static/route", []string{"10.9.0.0/16"}); rt == nil || rt.Entry("interface", []string{"eth1"}) == nil {
		t.Errorf("route on eth1: %v", rt)
	}
	if v := r.EntryAt("routing/static/vrf", []string{"red"}); v == nil || v.EntryAt("route", []string{"10.8.0.0/16"}).Entry("next-hop", []string{"10.0.0.1"}) == nil {
		t.Errorf("red's route: %v", v)
	}
	if w := r.EntryAt("vpn/wireguard", []string{"wg0"}); w == nil || w.Leaf("listen-port") != "51820" || w.Entry("peer", []string{"phone"}) == nil {
		t.Errorf("wireguard: %v", r.NodeAt("vpn"))
	}
	if o := r.EntryAt("vpn/openvpn", []string{"ovpn0"}); o == nil || o.Leaf("port") != "1195" {
		t.Errorf("openvpn: %v", r.NodeAt("vpn"))
	}
	if i := r.Entry("interface", []string{"wg0"}); i.Leaf("type") != "wireguard" || len(i.Lists) > 0 {
		t.Errorf("wg0: %v %v", i.Leaves, i.Lists)
	}
	if v := r.EntryAt("ipam/vrf", []string{"red"}); v == nil || v.Entry("prefix", []string{"10.1.0.0/16"}) == nil || v.Entry("address", []string{"10.1.0.5"}) == nil || r.EntryAt("ipam/prefix", []string{"192.0.2.0/24"}) == nil {
		t.Errorf("ipam: %v", r.NodeAt("ipam"))
	}
	if errs := tr.Validate(); len(errs) > 0 {
		t.Errorf("not valid: %v", errs)
	}
}
