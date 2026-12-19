// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/fwconfig"
)

// withVPNRefs adds rules matching a VPN user and a role, the role's with
// a literal address too.
func withVPNRefs(doc fwconfig.Document) fwconfig.Document {
	doc.VPNRoles = []fwconfig.VPNRole{{Name: "sales team", Members: []string{"bob"}, Groups: []string{"CN=Sales,DC=example,DC=com"}}}
	in := &doc.Instances[0]
	in.Rules = append(append([]fwconfig.Rule(nil), in.Rules...),
		fwconfig.Rule{Chain: fwconfig.ChainForward, SrcAddrs: []string{"user:alice"}, DstAddrs: []string{"192.0.2.10"}, Action: fwconfig.ActionAccept, Description: "alice"},
		fwconfig.Rule{Chain: fwconfig.ChainForward, SrcAddrs: []string{"role:sales team", "10.9.0.0/24"}, Action: fwconfig.ActionAccept, Description: "sales"},
		fwconfig.Rule{Chain: fwconfig.ChainInput, DstAddrs: []string{"user:alice"}, Action: fwconfig.ActionDrop, Description: "to alice"},
	)
	return doc
}

func TestVPNSets(t *testing.T) {
	doc := withVPNRefs(fwconfig.SampleDocument())
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	paths := DefaultPaths()
	b, err := Render(doc, Options{Paths: paths, Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	var nft string
	for _, f := range b.Files {
		if strings.HasSuffix(f.Path, ".nft") && strings.Contains(f.Content, "U_alice") {
			nft = f.Content
		}
	}
	role := VPNSetKey("role:sales team")
	if !strings.HasPrefix(role, "R") || strings.Contains(role, " ") {
		t.Errorf("role key %q", role)
	}
	for _, want := range []string{
		"set U_alice_v4 {\n\t\ttype ipv4_addr\n\t}",
		"set U_alice_v6 {\n\t\ttype ipv6_addr\n\t}",
		"ip saddr @U_alice_v4 ip daddr 192.0.2.10",
		"ip saddr @" + role + "_v4",
		"ip saddr 10.9.0.0/24",
		"ip6 saddr @" + role + "_v6",
		"ip6 daddr @U_alice_v6",
		`include "` + paths.VPNSetFile("user:alice") + `"`,
		`include "` + paths.VPNSetFile("role:sales team") + `"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q in\n%s", want, nft)
		}
	}
	if strings.Contains(nft, "ip6 saddr 10.9.0.0/24") || strings.Contains(nft, "ip6 daddr 192.0.2.10") {
		t.Error("an IPv4 literal in an IPv6 match")
	}

	got := VPNSetElements("user:alice", []netip.Addr{netip.MustParseAddr("10.8.0.2"), netip.MustParseAddr("fd00:8::2"), netip.MustParseAddr("10.8.1.2")})
	want := "# user:alice: 2 IPv4 and 1 IPv6 addresses. Written by portitor-agent.\n" +
		"add element inet firewall U_alice_v4 { 10.8.0.2, 10.8.1.2 }\n" +
		"add element inet firewall U_alice_v6 { fd00:8::2 }\n"
	if got != want {
		t.Errorf("elements:\n%s", got)
	}
	if got := VPNSetElements("user:x\ny", nil); strings.Count(got, "\n") != 1 {
		t.Errorf("a control character in the comment: %q", got)
	}
	if got := VPNSetReload("user:alice", paths); got != "flush set inet firewall U_alice_v4\nflush set inet firewall U_alice_v6\ninclude \""+paths.VPNSetFile("user:alice")+"\"\n" {
		t.Errorf("reload:\n%s", got)
	}
}
