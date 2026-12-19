// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/fwconfig"
)

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, x := range s {
		out = append(out, netip.MustParseAddr(x))
	}
	return out
}

func TestVPNSetAddrs(t *testing.T) {
	roles := []fwconfig.VPNRole{{Name: "sales", Members: []string{"bob"}, Groups: []string{"CN=Sales,DC=example,DC=com"}}}
	sessions := []vpnSession{
		{User: "alice", Addrs: addrs("10.8.0.2", "fd00:8::2")},
		{User: "alice", Addrs: addrs("10.9.0.7")}, // a second device
		{User: "bob", Addrs: addrs("10.8.0.3")},
		{User: "carol", Addrs: addrs("10.8.0.4")}, // in Sales by the directory
		{User: "dave", Addrs: addrs("10.8.0.5")},
	}
	groups := map[string][]string{"carol": {"cn=sales,dc=example,dc=com"}, "dave": {"CN=Other,DC=example,DC=com"}}
	got := vpnSetAddrs([]string{"user:alice", "role:sales", "role:gone", "user:nobody"}, roles, sessions, groups)
	want := map[string][]netip.Addr{
		"user:alice":  addrs("10.8.0.2", "10.9.0.7", "fd00:8::2"),
		"role:sales":  addrs("10.8.0.3", "10.8.0.4"),
		"role:gone":   nil,
		"user:nobody": nil,
	}
	for ref, w := range want {
		if !slices.Equal(got[ref], w) {
			t.Errorf("%s: %v, want %v", ref, got[ref], w)
		}
	}
}

func TestLeftAddrs(t *testing.T) {
	if got := leftAddrs(addrs("10.0.0.1", "10.0.0.2", "fd00::1"), addrs("10.0.0.2")); !slices.Equal(got, addrs("10.0.0.1", "fd00::1")) {
		t.Errorf("%v", got)
	}
	if got := leftAddrs(nil, addrs("10.0.0.2")); got != nil {
		t.Errorf("a login drops %v", got)
	}
}

// The directory groups of the users who logged in survive a restart.
func TestVPNGroupsKept(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpn-groups.json")
	m := newVPNAuth()
	m.loadGroups(path)
	m.setGroups("carol", []string{"CN=Sales,DC=example,DC=com"})
	m2 := newVPNAuth()
	m2.loadGroups(path)
	if got := m2.groupsOf()["carol"]; !slices.Equal(got, []string{"CN=Sales,DC=example,DC=com"}) {
		t.Errorf("after a restart: %v", got)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file: %v %v", fi, err)
	}
}

func TestParseAddrs(t *testing.T) {
	if got := parseAddrs("10.8.0.2", "", "fd00::2/64", "::ffff:10.1.1.1", "bad"); !slices.Equal(got, addrs("10.8.0.2", "fd00::2", "10.1.1.1")) {
		t.Errorf("%v", got)
	}
}

// TestVPNSetsFollowSessions: the files follow the sessions, a logout
// empties them, and an unknown state of the servers leaves them alone.
func TestVPNSetsFollowSessions(t *testing.T) {
	a, _ := testAgent(t)
	doc := fwconfig.SampleDocument()
	doc.VPNRoles = []fwconfig.VPNRole{{Name: "sales", Members: []string{"bob"}}}
	in := &doc.Instances[0]
	in.Rules = append(in.Rules,
		fwconfig.Rule{Chain: fwconfig.ChainForward, SrcAddrs: []string{"user:alice"}, Action: fwconfig.ActionAccept},
		fwconfig.Rule{Chain: fwconfig.ChainForward, SrcAddrs: []string{"role:sales"}, Action: fwconfig.ActionAccept})
	var sessions []vpnSession
	known := true
	a.vpnSets.sessions = func(context.Context) ([]vpnSession, bool) { return sessions, known }
	dropped := map[string][]netip.Addr{}
	a.vpnSets.dropConns = func(ns string, x []netip.Addr) error {
		dropped[ns] = append(dropped[ns], x...)
		return nil
	}
	ctx := context.Background()
	if _, err := a.Apply(ctx, doc, 0); err != nil {
		t.Fatal(err)
	}
	read := func(ref string) string {
		b, err := os.ReadFile(a.cfg.Paths.VPNSetFile(ref))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := read("user:alice"); strings.Contains(got, "add element") {
		t.Errorf("before a login: %q", got)
	}

	sessions = []vpnSession{{User: "alice", Addrs: addrs("10.8.0.2")}, {User: "bob", Addrs: addrs("10.8.0.3")}}
	if err := a.syncVPNSets(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read("user:alice"); !strings.Contains(got, "add element inet firewall U_alice_v4 { 10.8.0.2 }") {
		t.Errorf("logged in: %q", got)
	}
	if got := read("role:sales"); !strings.Contains(got, "add element inet firewall R_sales_v4 { 10.8.0.3 }") {
		t.Errorf("role: %q", got)
	}

	// The servers can't be asked: nothing changes.
	sessions, known = nil, false
	if err := a.syncVPNSets(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read("user:alice"); !strings.Contains(got, "10.8.0.2") {
		t.Errorf("unknown: %q", got)
	}

	// Alice logs out.
	sessions, known = []vpnSession{{User: "bob", Addrs: addrs("10.8.0.3")}}, true
	if err := a.syncVPNSets(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read("user:alice"); strings.Contains(got, "add element") {
		t.Errorf("logged out: %q", got)
	}
	// Her connections end, in the namespace of the rules that matched her.
	if ns := in.NetnsName(); len(dropped) != 1 || !slices.Equal(dropped[ns], addrs("10.8.0.2")) {
		t.Errorf("dropped %v", dropped)
	}
	clear(dropped)

	// An apply keeps what the sessions gave; a reference no longer used
	// loses its file.
	in.Rules = in.Rules[:len(in.Rules)-1]
	if _, err := a.Apply(ctx, doc, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.cfg.Paths.VPNSetFile("role:sales")); !os.IsNotExist(err) {
		t.Errorf("role's file stays: %v", err)
	}
	doc.VPNRoles = nil
	in.Rules = append(in.Rules, fwconfig.Rule{Chain: fwconfig.ChainForward, DstAddrs: []string{"user:bob"}, Action: fwconfig.ActionAccept})
	sessions = []vpnSession{{User: "bob", Addrs: addrs("10.8.0.3")}}
	if _, err := a.Apply(ctx, doc, 0); err != nil {
		t.Fatal(err)
	}
	if err := a.syncVPNSets(ctx); err != nil {
		t.Fatal(err)
	}
	if got := read("user:bob"); !strings.Contains(got, "10.8.0.3") {
		t.Errorf("new reference: %q", got)
	}
}
