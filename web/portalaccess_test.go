// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"net/netip"
	"testing"
)

func TestClusterAccessPlan(t *testing.T) {
	addrs := [2]netip.Addr{netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("10.9.0.2")}
	rules, made, err := clusterAccessPlan("c1", addrs, DefaultClusterAccessPorts, []string{"lan"}, "mgmt")
	if err != nil {
		t.Fatal(err)
	}
	if len(made) != 4 || len(rules) != 5 {
		t.Fatalf("made %+v, rules %+v", made, rules)
	}
	want := []ClusterAccessRule{
		{"primary", "ssh", "tcp", 2201, "10.9.0.1"}, {"primary", "snmp", "udp", 16101, "10.9.0.1"},
		{"secondary", "ssh", "tcp", 2202, "10.9.0.2"}, {"secondary", "snmp", "udp", 16102, "10.9.0.2"},
	}
	for i, w := range want {
		if made[i] != w {
			t.Errorf("rule %d: %+v, want %+v", i, made[i], w)
		}
	}
	if r := rules[0]; r["kind"] != "dnat" || r["dst-ports"] != "2201" || r["to-port"] != 22 || r["description"] != "cluster access c1: primary ssh" {
		t.Errorf("dnat %+v", r)
	}
	m := rules[4]
	if m["kind"] != "masquerade" || m["out-interfaces"].([]string)[0] != "mgmt" || len(m["dst-addrs"].([]string)) != 2 {
		t.Errorf("masquerade %+v", m)
	}

	// Ports 0 map nothing; none at all: no masquerade either.
	if rules, _, err := clusterAccessPlan("c1", addrs, ClusterAccessPorts{}, []string{"lan"}, "mgmt"); err != nil || len(rules) != 0 {
		t.Errorf("no ports: %v, %v", rules, err)
	}
	for _, p := range []ClusterAccessPorts{
		{SSH: [2]int{2201, 2201}},
		{SSH: [2]int{70000, 0}},
	} {
		if _, _, err := clusterAccessPlan("c1", addrs, p, []string{"lan"}, "mgmt"); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
	if _, _, err := clusterAccessPlan("c1", [2]netip.Addr{addrs[0]}, DefaultClusterAccessPorts, []string{"lan"}, "mgmt"); err == nil {
		t.Error("accepted a missing secondary")
	}
}
