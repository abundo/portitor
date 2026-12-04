// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"fmt"
	"testing"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
)

func TestConditions(t *testing.T) {
	doc := &fwconfig.Document{Instances: []fwconfig.Instance{
		{Name: "fw", Default: true, Interfaces: []fwconfig.Interface{
			{Name: "eth0", Kind: fwconfig.KindPhysical, Enabled: true, IPv4Mode: fwconfig.ModeDHCP},
			{Name: "eth1", Kind: fwconfig.KindPhysical, Enabled: false},
			{Name: "wg0", Kind: fwconfig.KindWireGuard, Enabled: true},
		}},
		{Name: "guest", Interfaces: []fwconfig.Interface{
			{Name: "eth2", Kind: fwconfig.KindPhysical, Enabled: true},
		}},
	}}
	f := conditionFacts{doc: doc,
		up:     map[string]map[string]bool{"fw": {"eth0": true, "eth1": false}, "guest": {"eth2": false}},
		leases: []agentapi.Lease{{Instance: "fw", Interface: "eth0", State: "requesting"}},
		disks:  []agentapi.DiskStatus{{Mount: "/", Total: 100, Free: 5}, {Mount: "/boot", Total: 100, Free: 50}},
	}
	got := fmt.Sprint(conditions(f))
	want := "[{link.down  eth0 false Interface eth0 has no carrier Interface eth0 is up} " +
		"{dhcp-client.no-lease  eth0 true Interface eth0 has no DHCP lease Interface eth0 has a DHCP lease} " +
		"{link.down guest eth2 true Interface eth2 has no carrier Interface eth2 is up} " +
		"{disk.full  / true Filesystem / is 95% full Filesystem / is 95% full} " +
		"{disk.full  /boot false Filesystem /boot is 50% full Filesystem /boot is 50% full}]"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	f.standby = true
	if c := conditions(f); len(c) != 2 {
		t.Errorf("a standby's links checked: %v", c)
	}
}

func TestRoutingConditions(t *testing.T) {
	doc := &fwconfig.Document{Instances: []fwconfig.Instance{{Name: "fw", Default: true, Interfaces: []fwconfig.Interface{
		{Name: "ipsec0", Kind: fwconfig.KindIPsec, Enabled: true, IPsec: &fwconfig.IPsec{}},
		{Name: "ipsec1", Kind: fwconfig.KindIPsec, Enabled: true, IPsec: &fwconfig.IPsec{Peer: fwconfig.IPsecPeer{Start: fwconfig.IPsecStartPassive}}},
	}}}}
	full := map[[4]string]bool{{"fw", "", "2", "10.0.0.9"}: true}
	f := routingFacts{doc: doc, ospfFull: full,
		bgp: &agentapi.BGPResponse{Instances: []agentapi.BGPInstance{{Instance: "fw", VRF: "red", Peers: []agentapi.BGPPeerInfo{
			{Address: "192.0.2.1", State: "Active"}, {Address: "192.0.2.2", State: "Idle (Admin)"}, {Address: "192.0.2.3", State: "Established"}}}}},
		ospf: &agentapi.OSPFResponse{Instances: []agentapi.OSPFInstance{{Instance: "fw", V2: &agentapi.OSPFState{
			Neighbors: []agentapi.OSPFNeighborInfo{{RouterID: "10.0.0.8", State: "Full/DR"}}}}}},
		ipsec: &agentapi.IPsecResponse{Instances: []agentapi.IPsecInstance{{Instance: "fw"}}},
	}
	var got []string
	for _, c := range routingConditions(f) {
		got = append(got, fmt.Sprintf("%s %s %v", c.kind, c.key, c.on))
	}
	want := map[string]bool{"bgp.down red/192.0.2.1 true": true, "bgp.down red/192.0.2.3 false": true,
		"ospf.down v2 10.0.0.8 false": true, "ospf.down v2 10.0.0.9 true": true, "ipsec.down ipsec0 true": true}
	if len(got) != len(want) {
		t.Fatalf("%q", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected %s (all: %q)", g, got)
		}
	}
}
