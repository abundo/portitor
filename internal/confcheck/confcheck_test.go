// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/wgkeys"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/schema"
)

func tree(t *testing.T, js string) *datastore.Tree {
	t.Helper()
	tr := datastore.New(schema.MustLoad())
	if err := tr.UnmarshalJSON([]byte(js)); err != nil {
		t.Fatal(err)
	}
	return tr
}

const base = `{"portitor:instance": [
	{"name": "host", "is-default": true, "firewall": "fw",
	 "interface": [{"name": "wan0", "type": "physical", "addresses": ["192.0.2.1/24"]},
	               {"name": "lan0", "type": "physical", "addresses": ["10.0.0.1/24"]}]},
	{"name": "lab", "firewall": "fw", "interface": [{"name": "eth1", "type": "physical"}]}
]}`

// edit applies fn to a copy of before, normalizes what changed and checks
// the result as a save does.
func edit(t *testing.T, before *datastore.Tree, fn func(*datastore.Tree) error) error {
	t.Helper()
	work := before.Clone()
	if err := fn(work); err != nil {
		t.Fatal(err)
	}
	changed := datastore.ChangedEntries(before, work)
	if err := Normalize(before, work, changed); err != nil {
		return err
	}
	if errs := CheckEntries(work, changed); len(errs) > 0 {
		return errs[0]
	}
	return nil
}

func path(s string) datastore.Path {
	var p datastore.Path
	for _, step := range strings.Split(s, "/") {
		name, key, ok := strings.Cut(step, "=")
		e := datastore.Elem{Name: name}
		if ok {
			e.Keys = strings.Split(key, ",")
		}
		p = append(p, e)
	}
	return p
}

func TestHooks(t *testing.T) {
	tr := tree(t, base)
	if errs := Check(tr); len(errs) > 0 {
		t.Fatalf("base: %v", errs)
	}
	for what, c := range map[string]struct {
		body string
		at   string
		want string // "" accepted
	}{
		"route without gateway":  {`{"prefix": "default"}`, "routing/static/route", "a next hop (a gateway) or an interface"},
		"route with gateway":     {`{"prefix": "default", "next-hop": [{"gateway": "192.0.2.254"}]}`, "routing/static/route", ""},
		"BFD without gateway":    {`{"prefix": "10.9.0.0/16", "interface": [{"interface": "lan0", "bfd": true}]}`, "routing/static/route", "needs one"},
		"SYN proxy on input":     {`{"id": 4, "chain": "input", "action": "accept", "syn-proxy": true, "services": ["ssh"]}`, "firewall/rules/rule", "only a forward rule"},
		"SYN proxy forward ssh":  {`{"id": 5, "chain": "forward", "action": "accept", "syn-proxy": true, "services": ["ssh"]}`, "firewall/rules/rule", ""},
		"unknown service":        {`{"id": 6, "chain": "input", "services": ["nosuch"]}`, "firewall/rules/rule", "no service"},
		"unknown interface":      {`{"id": 7, "chain": "input", "in-interfaces": ["eth9"]}`, "firewall/rules/rule", "not an interface"},
		"unknown IP list":        {`{"id": 8, "chain": "input", "src-addrs": ["@bad"]}`, "firewall/rules/rule", "no IP list"},
		"HA role in a VF":        {`{"name": "eth2", "type": "physical", "cluster-role": "cluster_link"}`, "virtual-firewall=lab/interface", "not of a virtual firewall"},
		"HA role on the host":    {`{"name": "eth2", "type": "physical", "cluster-role": "cluster_link"}`, "interface", ""},
		"address twice":          {`{"name": "lan1", "type": "physical", "addresses": ["10.0.0.1/24"]}`, "interface", "already on lan0"},
		"reservation, no name":   {`{"address": "10.0.0.9", "mac": "02:00:00:00:00:09"}`, "ipam/address", "needs a DNS name"},
		"DHCP range outside":     {`{"prefix": "10.0.0.0/24", "dhcp-enabled": true, "dhcp-range-start": "10.0.1.1", "dhcp-range-end": "10.0.1.9"}`, "ipam/prefix", "not inside"},
		"link in one VF":         {`{"name": "l1", "instance-a": "lab", "interface-a": "x0", "instance-b": "lab", "interface-b": "x1"}`, "link", "two different"},
		"NAT ports, no protocol": {`{"id": 9, "kind": "dnat", "to-addr": "10.0.0.5", "dst-ports": "80"}`, "firewall/nat/rule", "need protocol"},
	} {
		err := edit(t, tr, func(w *datastore.Tree) error {
			return w.EditJSON(path(c.at), datastore.EditCreate, []byte(c.body))
		})
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s refused: %v", what, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", what, err, c.want)
		}
	}

	// A WireGuard interface gets its keys; its kind can't change after.
	work := tr.Clone()
	if err := work.EditJSON(path("interface"), datastore.EditCreate, []byte(`{"name": "wg0", "type": "wireguard", "addresses": ["10.99.0.1/24"]}`)); err != nil {
		t.Fatal(err)
	}
	if err := Normalize(tr, work, datastore.ChangedEntries(tr, work)); err != nil {
		t.Fatal(err)
	}
	wg := work.Root.EntryAt("vpn/wireguard", []string{"wg0"})
	if wg == nil || wg.Leaves["private-key"] == "" || wg.Leaves["public-key"] == "" {
		t.Errorf("no keys: %v", wg)
	}
	// A pasted private key gets its public key.
	priv, pub, _ := wgkeys.Generate()
	pasted := work.Clone()
	if err := pasted.Set(path("vpn/wireguard=wg0/private-key"), priv); err != nil {
		t.Fatal(err)
	}
	if err := Normalize(work, pasted, datastore.ChangedEntries(work, pasted)); err != nil {
		t.Fatal(err)
	}
	if got := pasted.Root.EntryAt("vpn/wireguard", []string{"wg0"}).Leaves["public-key"]; got != pub {
		t.Errorf("public key %q, want %q", got, pub)
	}
	if err := edit(t, work, func(w *datastore.Tree) error {
		return w.Set(path("interface=wg0/type"), "physical")
	}); err == nil || !strings.Contains(err.Error(), "can't change") {
		t.Errorf("kind changed: %v", err)
	}

	// A new virtual firewall resolves from the root servers.
	work = tr.Clone()
	if err := work.EditJSON(path("virtual-firewall"), datastore.EditCreate, []byte(`{"name": "shop"}`)); err != nil {
		t.Fatal(err)
	}
	if err := Normalize(tr, work, datastore.ChangedEntries(tr, work)); err != nil {
		t.Fatal(err)
	}
	shop := work.Root.Entry("virtual-firewall", []string{"shop"})
	if got := shop.LeafAt("dns-server/upstream"); got != "root" {
		t.Errorf("dns-upstream %q", got)
	}
	if len(shop.ListAt("firewall/rate-limit/rate")) != 3 || shop.EntryAt("firewall/rate-limit/rate", []string{"dns server"}).Leaf("service") != "dns" {
		t.Errorf("rate limits: %v", shop.ListAt("firewall/rate-limit/rate"))
	}
	if rs := shop.ListAt("firewall/rules/rule"); len(rs) != 1 || rs[0].Leaf("chain") != "output" || rs[0].Leaf("description") != "allow all output" {
		t.Errorf("rules: %v", rs)
	}
}

func TestObjectHooks(t *testing.T) {
	tr := tree(t, `{"portitor:host": [{"name": "nas", "addresses": ["10.0.0.5"]}],
		"portitor:address-list": [{"name": "a", "entries": ["b"]}, {"name": "b", "entries": ["nas"]}],
		"portitor:instance": [{"name": "host", "is-default": true, "firewall": "fw"}, {"name": "lab", "firewall": "fw"}]}`)
	if errs := Check(tr); len(errs) > 0 {
		t.Fatalf("base: %v", errs)
	}
	for what, c := range map[string]struct{ at, body, want string }{
		"a loop":               {"objects/address-list=b", `{"entries": ["a"]}`, "contains itself"},
		"a host's name":        {"objects/address-list=nas", `{"entries": ["10.0.0.1"]}`, "a host is named nas"},
		"a predefined name":    {"objects/service=ssh", `{"type": "tcp/udp/sctp", "port": [{"protocol": "tcp", "dst-lo": 2222, "dst-hi": 0, "src-lo": 0, "src-hi": 0}]}`, "predefined"},
		"CrowdSec, no key":     {"objects/ip-list=cs", `{"source": "crowdsec", "url": "https://lapi.example/"}`, "bouncer API key"},
		"a key over http":      {"objects/ip-list=cs", `{"source": "crowdsec", "url": "http://lapi.example/", "api-key": "k"}`, "unencrypted"},
		"syslog over sctp":     {"log/syslog-server=7", `{"address": "192.0.2.1", "protocol": "sctp"}`, "protocol"},
		"a bad schedule":       {"task=t", `{"kind": "command", "schedule": "every day", "command": "true"}`, "schedule"},
		"shaping with a burst": {"virtual-firewall=lab/firewall/rate-limit/rate=s", `{"rate": 10, "shape": true, "burst": 5, "unit": "pps"}`, "unit"},
	} {
		err := edit(t, tr, func(w *datastore.Tree) error {
			return w.EditJSON(path(c.at), datastore.EditMerge, []byte(c.body))
		})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", what, err, c.want)
		}
	}
}

func TestRoutingHooks(t *testing.T) {
	tr := tree(t, `{"portitor:instance": [{"name": "host", "is-default": true, "firewall": "fw",
		"vrf": [{"name": "blue", "route-table": 100}],
		"prefix-list": [{"name": "lan", "family": "ipv4", "entry": [{"seq": 10, "action": "permit", "prefix": "10.0.0.0/8"}]}],
		"route-map": [{"name": "out", "entry": [{"seq": 10, "action": "deny", "match-prefix-list": "lan", "set-metric": 5}]}],
		"bgp-peer-group": [{"name": "core", "peer-as": "65001", "vrf": "blue"}]}]}`)
	if err := Normalize(datastore.New(tr.Root.S), tr, datastore.ChangedEntries(datastore.New(tr.Root.S), tr)); err != nil {
		t.Fatal(err)
	}
	e := tr.Root.EntryAt("routing/route-map", []string{"out"}).Entry("entry", []string{"10"})
	if _, ok := e.Leaves["set-metric"]; ok {
		t.Error("a deny entry kept what it sets")
	}
	// A prefix list renamed: the route map follows.
	if err := tr.Rename(path("routing/prefix-list=lan"), []string{"inside"}); err != nil {
		t.Fatal(err)
	}
	if got := e.Leaf("match-prefix-list"); got != "inside" {
		t.Errorf("match-prefix-list %q after the rename", got)
	}
	err := edit(t, tr, func(w *datastore.Tree) error {
		return w.EditJSON(path("routing/bgp/neighbor"), datastore.EditCreate, []byte(`{"address": "192.0.2.9", "peer-group": "core"}`))
	})
	// The VRF's peer group is no group of the main table's neighbour.
	if err == nil || !strings.Contains(err.Error(), "peer-as: missing") {
		t.Errorf("a neighbour with another VRF's group: %v", err)
	}
}

func TestServiceHooks(t *testing.T) {
	tr := tree(t, `{"portitor:instance": [
		{"name": "host", "is-default": true, "firewall": "fw",
		 "interface": [{"name": "wan0", "type": "physical"}],
		 "dns-soa-template": [{"name": "std", "mname": "ns1.example.com", "rname": "hostmaster.example.com"}]},
		{"name": "lab", "firewall": "fw", "interface": [{"name": "eth1", "type": "physical"}],
		 "dns-zone": [{"name": "lab.example", "dns-template": "fw-t"}]}],
		"portitor:dns-soa-template": [{"name": "fw-std", "mname": "ns1.example.com", "rname": "hostmaster.example.com"}],
		"portitor:dns-template": [{"name": "fw-t", "soa-template": "fw-std", "nameserver": [{"name": "ns1.example.com", "address": ""}]}]}`)
	work := tr.Clone()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(work.EditJSON(path("virtual-firewall=lab/interface"), datastore.EditCreate, []byte(`{"name": "ovpn0", "type": "openvpn", "addresses": ["10.8.0.1/24"]}`)))
	must(work.EditJSON(path("virtual-firewall=lab/vpn/openvpn"), datastore.EditCreate, []byte(`{"interface": "ovpn0", "mode": "udp", "role": "vf-lab"}`)))
	must(work.EditJSON(path("certificates/certificate"), datastore.EditCreate, []byte(`{"name": "web", "common-name": "FW.Example.com.", "domains": ["vpn.example.com"], "interface": "wan0"}`)))
	must(Normalize(tr, work, datastore.ChangedEntries(tr, work)))
	o := work.Root.Entry("virtual-firewall", []string{"lab"}).EntryAt("vpn/openvpn", []string{"ovpn0"})
	if o.Leaf("tls-crypt") == "" || o.Leaf("require-role") != "true" {
		t.Errorf("OpenVPN: %v", o.Leaves)
	}
	crt := work.Root.EntryAt("certificates/certificate", []string{"web"})
	if got := crt.LeafLists["domains"]; len(got) != 2 || got[0] != "fw.example.com" {
		t.Errorf("domains %v", got)
	}
	if errs := CheckEntries(work, datastore.ChangedEntries(tr, work)); len(errs) > 0 {
		t.Errorf("checks: %v", errs)
	}
	for what, c := range map[string]struct{ at, body, want string }{
		"a second OpenVPN on the same port":            {"virtual-firewall=lab", `{"interface": [{"name": "ovpn1", "type": "openvpn", "addresses": ["10.7.0.1/24"]}], "vpn": {"openvpn": [{"interface": "ovpn1", "mode": "udp"}]}}`, "listens on port"},
		"the firewall's SOA name in a VF that uses it": {"virtual-firewall=lab/dns-server/soa-template=fw-std", `{"mname": "ns.lab.example", "rname": "h.lab.example"}`, "used here too"},
		"SNMP with no way in":                          {"virtual-firewall=lab", `{"snmp": {"enabled": true}}`, "community"},
		"a TSIG key, no secret":                        {"virtual-firewall=lab/dns-update=up", `{"interface": "eth1", "server": "192.0.2.53", "zone": "example.com", "tsig-name": "k"}`, "secret"},
	} {
		err := edit(t, work, func(w *datastore.Tree) error {
			return w.EditJSON(path(c.at), datastore.EditMerge, []byte(c.body))
		})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", what, err, c.want)
		}
	}
}
