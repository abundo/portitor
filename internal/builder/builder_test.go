// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package builder

import (
	"reflect"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/confview"
	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/datastore/sqlmap"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/records"
	"github.com/abundo/portitor/internal/schema"
	"github.com/abundo/portitor/internal/wgkeys"
	"github.com/abundo/portitor/models"
)

// testDB is a test's records (the ids are kept in them).
type testRecs struct{ rec *records.Files }

func testDB(t *testing.T) *testRecs {
	t.Helper()
	return &testRecs{rec: records.NewFiles("")}
}

// setID keeps the id of the entry at path.
func setID(t *testing.T, db *testRecs, path, tbl string, id int64) {
	t.Helper()
	if err := db.rec.UpdateIDs(func(ids sqlmap.IDs) { ids.Set(path, tbl, id) }); err != nil {
		t.Fatal(err)
	}
}

// testTrees are the configuration trees the tests make, by database.
var testTrees = map[*testRecs]*testTree{}

type testTree struct {
	tree *datastore.Tree
	add  *sqlmap.Adder
	ids  map[string]uint // the last id given, by table
}

// mustCreate makes v: a row of the database, or of a table of the
// configuration an entry of the test's tree, with the id the table would
// have given it (kept in config_ids).
func mustCreate(t *testing.T, db *testRecs, v any) {
	t.Helper()
	tbl, row, err := confview.RowOf(v)
	if err != nil {
		t.Fatal(err)
	}
	m, err := confview.Mapping()
	if err != nil {
		t.Fatal(err)
	}
	if m.Columns(tbl) == nil {
		t.Fatalf("%s is no list of the configuration", tbl)
	}
	tt := testTrees[db]
	if tt == nil {
		tree := datastore.New(schema.MustLoad())
		tt = &testTree{tree: tree, add: m.NewAdder(tree, sqlmap.Index{}), ids: map[string]uint{}}
		testTrees[db] = tt
		t.Cleanup(func() { delete(testTrees, db) })
		// The first firewall, as an installation starts with.
		if _, err := tt.add.Add("firewalls", sqlmap.Row{"id": int64(1), "name": "firewall"}); err != nil {
			t.Fatal(err)
		}
		tt.ids["firewalls"] = 1
		setID(t, db, "/firewall[name=firewall]", "firewalls", 1)
	}
	id := uint(0)
	if n, ok := row["id"].(int64); ok {
		id = uint(n)
	}
	if id == 0 {
		tt.ids[tbl]++
		id = tt.ids[tbl]
		row["id"] = int64(id)
		v.(interface{ SetID(uint) }).SetID(id)
	}
	tt.ids[tbl] = max(tt.ids[tbl], id)
	n, err := tt.add.Add(tbl, row)
	if err != nil {
		t.Fatalf("%s: %v", tbl, err)
	}
	setID(t, db, datastore.PathOf(n).String(tt.tree.Root.S), tbl, int64(id))
}

// mustJSON writes what the adder can't (the lists the tree groups by VRF
// or prefix): an edit of the host's tree at path (a "/"-separated list
// path), as RFC 7951 JSON.
func mustJSON(t *testing.T, db *testRecs, path, body string) {
	t.Helper()
	tt := testTrees[db]
	var p datastore.Path
	for name := range strings.SplitSeq(path, "/") {
		p = append(p, datastore.Elem{Name: name})
	}
	if err := tt.tree.EditJSON(p, datastore.EditMerge, []byte(body)); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func ptr(v uint) *uint { return &v }

func TestBuildHome(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1, DnsUpstream: "dhcp",
		DhcpEnabled: true, DhcpDomainName: "home.arpa", DhcpLeaseTime: 3600}
	mustCreate(t, db, &main)
	mustCreate(t, db, &models.InterfaceZone{InstanceID: main.ID, Name: "lan", Interfaces: models.StringList{"eth1", "wg0"}})
	mustCreate(t, db, &models.InterfaceZone{InstanceID: main.ID, Name: "empty"})

	eth0 := models.Interface{InstanceID: main.ID, Name: "eth0", Kind: "physical", Enabled: true, Ipv4Mode: "dhcp", DnsFromDhcp: true}
	eth1 := models.Interface{InstanceID: main.ID, Name: "eth1", Kind: "physical", Enabled: true, Ipv4Mode: "static", DnsListen: true,
		Addresses: models.StringList{"192.168.1.1/24"}}
	priv, _, _ := wgkeys.Generate()
	wg0 := models.Interface{InstanceID: main.ID, Name: "wg0", Kind: "wireguard", Enabled: true, Ipv4Mode: "static",
		Addresses: models.StringList{"10.99.0.1/24"}}
	for _, i := range []*models.Interface{&eth0, &eth1, &wg0} {
		mustCreate(t, db, i)
	}
	_, peerPub, _ := wgkeys.Generate()
	_, oldPub, _ := wgkeys.Generate()
	mustJSON(t, db, "vpn", `{"wireguard": [{"interface": "wg0", "private-key": "`+priv+`", "listen-port": 51820, "peer": [
		{"name": "phone", "public-key": "`+peerPub+`", "allowed-ips": ["10.99.0.2/32"]},
		{"name": "old", "enabled": false, "public-key": "`+oldPub+`"}]}]}`)

	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "192.168.0.0/16"})
	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "192.168.1.0/24", DhcpEnabled: true, DhcpRangeStart: "192.168.1.100", DhcpRangeEnd: "192.168.1.199"})
	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "10.99.0.0/24"})
	mustCreate(t, db, &models.IpamAddress{InstanceID: main.ID, Address: "192.168.1.1", DnsName: "gw.home.arpa"})
	mustCreate(t, db, &models.IpamAddress{InstanceID: main.ID, Address: "192.168.1.10", DnsName: "nas.home.arpa", Mac: "02:00:00:00:00:10"})

	soa := models.DnsSoaTemplate{InstanceID: main.ID, Name: "home", Mname: "gw.home.arpa", Rname: "hostmaster.home.arpa", Refresh: 86400, Retry: 7200, Expire: 3600000, Minimum: 3600}
	mustCreate(t, db, &soa)
	policy := models.DnsDnssecPolicy{InstanceID: main.ID, Name: "signed", KskAlgorithm: "ed25519", ZskAlgorithm: "ed25519"}
	mustCreate(t, db, &policy)
	tmpl := models.DnsTemplate{InstanceID: main.ID, Name: "home", SoaTemplateID: soa.ID, DefaultTtl: 600, DnssecPolicyID: &policy.ID,
		// gw's A record comes from IPAM already; ns.example.com is in no zone here.
		Nameservers: models.DnsNameserverList{{Name: "gw.home.arpa", Address: "192.168.1.1"}, {Name: "gw.home.arpa", Address: "fd00::1"},
			{Name: "ns1.home.arpa", Address: "192.168.1.2"}, {Name: "ns.example.com", Address: "192.0.2.53"}}}
	mustCreate(t, db, &tmpl)
	// Not used by any zone: stays out of the document.
	mustCreate(t, db, &models.DnsTemplate{InstanceID: main.ID, Name: "unused", SoaTemplateID: soa.ID, DefaultTtl: 600, Nameservers: models.DnsNameserverList{{Name: "ns.example.com"}}})

	zone := models.DnsZone{InstanceID: main.ID, Name: "home.arpa", Type: "forward", DnsTemplateID: &tmpl.ID}
	mustCreate(t, db, &zone)
	mustCreate(t, db, &models.DnsZone{InstanceID: main.ID, Name: "192.168.1.0/24", Type: "reverse4", DnsTemplateID: &tmpl.ID})
	mustCreate(t, db, &models.DnsRecord{ZoneID: zone.ID, Name: "www", Type: "CNAME", Value: "nas"})

	mustCreate(t, db, &models.Service{Name: "app", Type: models.ServiceTypePorts, Ports: models.ServicePortList{{Protocol: "udp", DstLo: 9000, DstHi: 9010}}})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Position: 2, Chain: "forward", InInterfaces: models.StringList{"lan"}, OutInterfaces: models.StringList{"eth0"}, Action: "accept", Enabled: true, Description: "second"})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Position: 1, Chain: "input", InInterfaces: models.StringList{"eth0"}, Services: models.StringList{"ping", "app"}, Action: "accept", Enabled: true, Description: "first"})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Position: 3, Chain: "forward", Action: "accept", Enabled: false})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Position: 4, Chain: "forward", Kind: models.RuleKindComment, Enabled: true, Description: "a comment"})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Position: 5, Chain: "forward", Kind: models.RuleKindGroup, Enabled: true, Description: "LAN"})
	mustCreate(t, db, &models.NatRule{InstanceID: main.ID, Kind: "dnat", InInterfaces: models.StringList{"eth0"}, Protocol: "tcp", DstPorts: "443", ToAddr: "192.168.1.10", Enabled: true})

	doc, err := Build(input(t, db), 42)
	if err != nil {
		t.Fatal(err)
	}
	in := doc.Instance("main")
	if doc.Generation != 42 || in == nil {
		t.Fatalf("%+v", doc)
	}
	if got := in.Interface("eth1").Addresses; len(got) != 1 || got[0] != "192.168.1.1/24" {
		t.Errorf("eth1 addresses %v", got)
	}
	if len(in.InterfaceZones) != 2 || in.InterfaceZones[1].Name != "lan" || strings.Join(in.InterfaceZones[1].Interfaces, " ") != "eth1 wg0" ||
		in.InterfaceZones[0].Interfaces == nil {
		t.Errorf("interface zones %+v", in.InterfaceZones)
	}
	if r := in.Rules[1]; strings.Join(r.InInterfaces, " ") != "lan" || strings.Join(r.OutInterfaces, " ") != "eth0" {
		t.Errorf("rule interfaces %+v", r)
	}
	if wg := in.Interface("wg0").WireGuard; wg == nil || len(wg.Peers) != 1 {
		t.Errorf("wireguard peers: %+v (disabled peers must be left out)", wg)
	}
	if len(in.Rules) != 4 || in.Rules[0].Description != "first" || in.Rules[2].Kind != fwconfig.RuleKindComment || in.Rules[2].Description != "a comment" ||
		in.Rules[3].Kind != fwconfig.RuleKindComment || in.Rules[3].Description != "group: LAN" {
		t.Errorf("rules not ordered by position / disabled not skipped / comment or group not kept: %+v", in.Rules)
	}
	if got, want := in.Rules[0].Services, []fwconfig.ServiceMatch{{Protocol: "icmp", ICMPType: "echo-request"}, {Protocol: "udp", DstPorts: "9000-9010"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("services %+v, want %+v", got, want)
	}
	if in.Rules[0].ID == 0 || in.Rules[1].ID == 0 || in.Rules[0].ID == in.Rules[1].ID || in.Rules[2].ID != 0 || in.Rules[3].ID != 0 {
		t.Errorf("rule ids must be the database ids, none on comments: %+v", in.Rules)
	}
	if len(in.DHCP.Subnets) != 1 {
		t.Fatalf("dhcp subnets %+v", in.DHCP.Subnets)
	}
	s := in.DHCP.Subnets[0]
	if s.Interface != "eth1" || s.Gateway != "192.168.1.1" || len(s.DNSServers) != 1 || s.DNSServers[0] != "192.168.1.1" {
		t.Errorf("dhcp subnet defaults: %+v", s)
	}
	dns := in.DNS
	if len(dns.ZoneTemplates) != 1 || len(dns.SOATemplates) != 1 || len(dns.DNSSECPolicies) != 1 {
		t.Errorf("dns templates: %+v %+v %+v (want only the used ones, once)", dns.ZoneTemplates, dns.SOATemplates, dns.DNSSECPolicies)
	} else if zt := dns.ZoneTemplates[0]; zt.SOA != "home" || zt.DNSSECPolicy != "signed" || zt.DefaultTTL != 600 {
		t.Errorf("zone template %+v", zt)
	}
	if in.DNS.Upstream != "dhcp" || in.DNS.DHCPInterface != "eth0" || in.DNS.Forwarders != nil {
		t.Errorf("dns upstream %q %q %v", in.DNS.Upstream, in.DNS.DHCPInterface, in.DNS.Forwarders)
	}
	fwd := in.DNS.Zones[1] // zones are ordered by name
	if fwd.Name != "home.arpa" || fwd.Template != "home" {
		t.Fatalf("zone %+v", fwd)
	}
	recs := fwd.Records
	var names []string
	for _, r := range recs {
		names = append(names, r.Name+"/"+r.Type+"/"+r.MAC)
	}
	joined := strings.Join(names, " ")
	for _, want := range []string{"www/CNAME/", "gw/A/", "gw/AAAA/", "ns1/A/", "nas/A/02:00:00:00:00:10"} {
		if !strings.Contains(joined, want) {
			t.Errorf("records %s lack %s", joined, want)
		}
	}
	if strings.Count(joined, "gw/A/") != 1 {
		t.Errorf("records %s: the nameserver's A record repeats the IPAM one", joined)
	}
	if zt := dns.ZoneTemplates[0]; strings.Join(zt.Nameservers, " ") != "gw.home.arpa ns1.home.arpa ns.example.com" {
		t.Errorf("zone template nameservers %v", zt.Nameservers)
	}
}

func TestBuildReportsProblems(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1}
	mustCreate(t, db, &main)
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth1", Kind: "physical", Enabled: true, Ipv4Mode: "static",
		Addresses: models.StringList{"192.168.1.0/24"}})
	mustCreate(t, db, &models.IpamAddress{InstanceID: main.ID, Address: "192.168.1.9", Mac: "02:00:00:00:00:09"})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Chain: "input", Services: models.StringList{"ghost"}, Action: "accept", Enabled: true})

	_, err := Build(input(t, db), 1)
	ve, ok := err.(*fwconfig.ValidationError)
	if !ok {
		t.Fatalf("want ValidationError, got %v", err)
	}
	joined := strings.Join(ve.Problems, "\n")
	for _, want := range []string{"192.168.1.0 is the network address", "MAC but no DNS name", `unknown service "ghost"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems lack %q:\n%s", want, joined)
		}
	}
}

func TestBuildIPv6AndObjects(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1, DhcpEnabled: true, DhcpDomainName: "home.arpa",
		DnsForwarders: models.StringList{"quad9"}, Nat64Prefix: "64:ff9b::/96", Dns64: true, Nat64: true,
		NtpEnabled: true, NtpServers: models.JSONList[fwconfig.NTPServer]{{Address: "pool.ntp.org", Pool: true, IBurst: true}}, NtpAllow: models.StringList{"10.0.0.0/8"},
		SnmpEnabled: true, SnmpLocation: "rack 1", SnmpCommunity: "s3cret", SnmpAllow: models.StringList{"10.0.0.0/8"}}
	mustCreate(t, db, &main)
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth0", Kind: "physical", Enabled: true, Ipv4Mode: "dhcp", Ipv6AcceptRA: true})
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth1", Kind: "physical", Enabled: true, Ipv4Mode: "static", DnsListen: true, Xlat464: true, NtpServe: true, SnmpServe: true,
		Addresses: models.StringList{"192.168.1.1/24", "fd00:1::1/64"}})
	mustCreate(t, db, &models.SnmpUser{InstanceID: main.ID, Name: "mon", Enabled: true, AuthProtocol: "SHA-256", AuthPassword: "authpass1", PrivProtocol: "AES", PrivPassword: "privpass1"})
	mustCreate(t, db, &models.SnmpUser{InstanceID: main.ID, Name: "off", AuthProtocol: "SHA", AuthPassword: "authpass1"})

	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "192.168.1.0/24", DhcpEnabled: true, DhcpRangeStart: "192.168.1.100", DhcpRangeEnd: "192.168.1.199"})
	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "fd00:1::/64", RaEnabled: true, RaSlaac: true, DhcpEnabled: true, DhcpRangeStart: "fd00:1::1000", DhcpRangeEnd: "fd00:1::1fff"})
	mustCreate(t, db, &models.IpamAddress{InstanceID: main.ID, Address: "fd00:1::10", DnsName: "nas.home.arpa", Mac: "02:00:00:00:00:10"})
	mustCreate(t, db, &models.DnsZone{InstanceID: main.ID, Name: "home.arpa", Type: "forward"})

	for _, o := range []models.AddressObject{
		{Name: "nas", Addresses: models.StringList{"192.168.1.10", "fd00:1::10"}},
		{Name: "remote", Addresses: models.StringList{"10.50.0.0/16", "fd00:50::/48"}},
		{Name: "upstream", Addresses: models.StringList{"192.168.1.254", "fd00:1::fe"}},
		{Name: "quad9", Addresses: models.StringList{"9.9.9.9", "2620:fe::fe"}},
	} {
		mustCreate(t, db, &o)
	}
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Chain: "forward", DstAddrs: models.StringList{"nas"}, Services: models.StringList{"ssh"}, Action: "accept", Enabled: true})
	mustCreate(t, db, &models.NatRule{InstanceID: main.ID, Kind: "dnat", InInterfaces: models.StringList{"eth0"}, Protocol: "tcp", DstPorts: "443", ToAddr: "nas", Enabled: true})
	mustJSON(t, db, "routing/static", `{"route": [{"prefix": "remote", "next-hop": [{"gateway": "upstream"}]}]}`)

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	in := doc.Instance("main")

	if got := strings.Join(in.Rules[0].DstAddrs, " "); got != "192.168.1.10 fd00:1::10" {
		t.Errorf("rule destination %q", got)
	}
	if len(in.NAT) != 2 || in.NAT[0].ToAddr != "192.168.1.10" || in.NAT[1].ToAddr != "fd00:1::10" {
		t.Errorf("a dual-stack target makes one NAT rule per version: %+v", in.NAT)
	}
	var routes []string
	for _, r := range in.Routes {
		routes = append(routes, r.Destination+" via "+r.Gateway)
	}
	if got := strings.Join(routes, ", "); got != "10.50.0.0/16 via 192.168.1.254, fd00:50::/48 via fd00:1::fe" {
		t.Errorf("routes: %s", got)
	}
	if got := strings.Join(in.DNS.Forwarders, " "); got != "9.9.9.9 2620:fe::fe" {
		t.Errorf("forwarders %q", got)
	}

	if len(in.DHCP.Subnets) != 2 {
		t.Fatalf("dhcp subnets %+v", in.DHCP.Subnets)
	}
	v6 := in.DHCP.Subnets[1]
	if v6.Prefix != "fd00:1::/64" || v6.Interface != "eth1" || v6.Gateway != "" || strings.Join(v6.DNSServers, " ") != "fd00:1::1" {
		t.Errorf("dhcpv6 subnet: %+v", v6)
	}
	if len(in.RA) != 1 {
		t.Fatalf("ra: %+v", in.RA)
	}
	ra := in.RA[0]
	if ra.Interface != "eth1" || len(ra.Prefixes) != 1 || !ra.Prefixes[0].Autonomous || !ra.Managed || !ra.Other ||
		strings.Join(ra.RDNSS, " ") != "fd00:1::1" || strings.Join(ra.DNSSL, " ") != "home.arpa" || ra.NAT64Prefix != "64:ff9b::/96" {
		t.Errorf("ra: %+v", ra)
	}
	if in.DHCP.Subnets[0].IPv6OnlyPreferred != fwconfig.IPv6OnlyWait || in.DHCP.Subnets[1].IPv6OnlyPreferred != 0 {
		t.Errorf("ipv6-only preferred: %+v", in.DHCP.Subnets)
	}
	if in.NAT64 == nil || in.NAT64.Prefix != "64:ff9b::/96" || len(in.NAT64.Pool4) != 0 || strings.Join(in.NAT64.Interfaces, " ") != "eth1" {
		t.Errorf("nat64 %+v", in.NAT64)
	}
	if in.NTP == nil || len(in.NTP.Servers) != 1 || !in.NTP.Servers[0].Pool || strings.Join(in.NTP.Interfaces, " ") != "eth1" || strings.Join(in.NTP.Allow, " ") != "10.0.0.0/8" {
		t.Errorf("ntp %+v", in.NTP)
	}
	if in.SNMP == nil || in.SNMP.Community != "s3cret" || in.SNMP.Location != "rack 1" || strings.Join(in.SNMP.Interfaces, " ") != "eth1" ||
		strings.Join(in.SNMP.Allow, " ") != "10.0.0.0/8" || len(in.SNMP.Users) != 1 || in.SNMP.Users[0].Name != "mon" {
		t.Errorf("snmp %+v", in.SNMP)
	}
	if in.DNS.DNS64 != "64:ff9b::/96" {
		t.Errorf("dns64 %q", in.DNS.DNS64)
	}
}

// Two DHCP prefixes on one interface are both served there, each with the
// interface's address in it as gateway (the renderer makes them a Kea
// shared network). A DHCPv4 reservation no longer needs the DNS server.
func TestBuildTwoPrefixesOnInterface(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1, DhcpEnabled: true}
	mustCreate(t, db, &main)
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth1", Kind: "physical", Enabled: true, Ipv4Mode: "static",
		Addresses: models.StringList{"192.168.1.1/24", "10.1.2.1/24"}})
	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "192.168.1.0/24", DhcpEnabled: true, DhcpRangeStart: "192.168.1.100", DhcpRangeEnd: "192.168.1.199"})
	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "10.1.2.0/24", DhcpEnabled: true, DhcpRangeStart: "10.1.2.100", DhcpRangeEnd: "10.1.2.199"})
	mustCreate(t, db, &models.DnsZone{InstanceID: main.ID, Name: "home.arpa", Type: "forward"})
	mustCreate(t, db, &models.IpamAddress{InstanceID: main.ID, Address: "10.1.2.10", DnsName: "tv.home.arpa", Mac: "02:00:00:00:00:10"})

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range doc.Instance("main").DHCP.Subnets {
		got = append(got, s.Prefix+" on "+s.Interface+" via "+s.Gateway)
	}
	if strings.Join(got, ", ") != "10.1.2.0/24 on eth1 via 10.1.2.1, 192.168.1.0/24 on eth1 via 192.168.1.1" {
		t.Errorf("dhcp subnets: %v", got)
	}
}

func TestBuildReportsObjectProblems(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1}
	mustCreate(t, db, &main)
	mustCreate(t, db, &models.AddressObject{Name: "net", Addresses: models.StringList{"10.0.0.0/8"}})
	mustCreate(t, db, &models.AddressObject{Name: "hollow"})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Chain: "input", SrcAddrs: models.StringList{"ghost"}, Action: "accept", Enabled: true})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Chain: "input", SrcAddrs: models.StringList{"hollow"}, Action: "accept", Enabled: true})
	mustCreate(t, db, &models.NatRule{InstanceID: main.ID, Kind: "dnat", ToAddr: "net", Enabled: true})

	_, err := Build(input(t, db), 1)
	ve, ok := err.(*fwconfig.ValidationError)
	if !ok {
		t.Fatalf("want ValidationError, got %v", err)
	}
	joined := strings.Join(ve.Problems, "\n")
	for _, want := range []string{`unknown host/prefix name "ghost"`, "hollow has no addresses", "net is not a host"} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems lack %q:\n%s", want, joined)
		}
	}
}

func TestBuildDelegatedPrefix(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1, DhcpDomainName: "home.arpa"}
	mustCreate(t, db, &main)
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth0", Kind: "physical", Enabled: true, Ipv4Mode: "dhcp",
		Ipv6AcceptRA: true, Dhcpv6: true, Dhcpv6Pd: true, Dhcpv6PdLength: 56})
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth1", Kind: "physical", Enabled: true, Ipv4Mode: "static", DnsListen: true,
		Addresses: models.StringList{"192.168.1.1/24", "<eth0>:1::1/64"}})

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	in := doc.Instance("main")
	if wan := in.Interfaces[0]; !wan.DHCPv6 || !wan.DHCPv6PD || wan.DHCPv6PDLength != 56 {
		t.Errorf("wan = %+v", wan)
	}
	want := []fwconfig.RAInterface{{
		Interface: "eth1",
		Prefixes:  []fwconfig.RAPrefix{{Prefix: "<eth0>:1::/64", Autonomous: true}},
		RDNSS:     []string{"<eth0>:1::1/64"},
		DNSSL:     []string{"home.arpa"},
	}}
	if !reflect.DeepEqual(in.RA, want) {
		t.Errorf("ra = %+v", in.RA)
	}
}

// DHCPv6 in a delegated /64: a subnet in the delegated form with the
// range's host parts, M and O set, and SLAAC off when asked.
func TestBuildDelegatedDHCP(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1, DhcpEnabled: true}
	mustCreate(t, db, &main)
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth0", Kind: "physical", Enabled: true, Ipv4Mode: "dhcp",
		Ipv6AcceptRA: true, Dhcpv6: true, Dhcpv6Pd: true})
	lan := models.Interface{InstanceID: main.ID, Name: "eth1", Kind: "physical", Enabled: true, Ipv4Mode: "static", DnsListen: true,
		Addresses: models.StringList{"<eth0>:1::1/64"}, DelegatedDhcp: true, DelegatedRangeStart: "::1000", DelegatedRangeEnd: "::1fff"}
	mustCreate(t, db, &lan)
	if err := testTrees[db].tree.Set(datastore.Path{{Name: "interface", Keys: []string{"eth1"}}, {Name: "delegated-slaac"}}, "false"); err != nil {
		t.Fatal(err)
	}

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	in := doc.Instance("main")
	wantSub := []fwconfig.DHCPSubnet{{Prefix: "<eth0>:1::/64", Interface: "eth1", RangeStart: "<eth0>:1::1000/128",
		RangeEnd: "<eth0>:1::1fff/128", DNSServers: []string{"<eth0>:1::1/64"}}}
	if !reflect.DeepEqual(in.DHCP.Subnets, wantSub) {
		t.Errorf("subnets = %+v", in.DHCP.Subnets)
	}
	if len(in.RA) != 1 || !in.RA[0].Managed || !in.RA[0].Other || in.RA[0].Prefixes[0].Autonomous {
		t.Errorf("ra = %+v", in.RA)
	}
	if err := doc.Validate(); err != nil {
		t.Error(err)
	}
}

// A VRF's BGP, OSPF and IS-IS are its own: the configs and neighbours of
// its id, and the OSPF and IS-IS interfaces on its interfaces.
func TestBuildVRFRouting(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1}
	mustCreate(t, db, &main)
	blue := models.Vrf{InstanceID: main.ID, Name: "blue", RouteTable: 10}
	mustCreate(t, db, &blue)
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth1", Kind: "physical", Enabled: true, Ipv4Mode: "static", Addresses: models.StringList{"192.0.2.1/24"}})
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth2", Kind: "physical", Enabled: true, Ipv4Mode: "static", Addresses: models.StringList{"10.2.0.1/24"}, Vrf: "blue"})
	// The same address in the VRF is another neighbour.
	mustJSON(t, db, "routing/bgp", `{"enabled": true, "autonomous-system": 65000, "neighbor": [{"address": "192.0.2.2", "peer-as": "65001"}],
		"vrf": [{"name": "blue", "enabled": true, "autonomous-system": 65000, "router-id": "10.2.0.1", "neighbor": [{"address": "192.0.2.2", "peer-as": "65002"}]}]}`)
	mustJSON(t, db, "routing/ospf", `{"enabled": true, "interface": [{"name": "eth1", "area": "0.0.0.0"}],
		"vrf": [{"name": "blue", "enabled": true, "interface": [{"name": "eth2", "area": "0.0.0.1"}]}]}`)
	mustJSON(t, db, "routing/isis", `{"vrf": [{"name": "blue", "enabled": true, "net": "49.0001.0000.0000.0001.00", "interface": [{"name": "eth2", "ipv4": true}]}]}`)

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	in := doc.Instance("main")
	if in.BGP == nil || len(in.BGP.Neighbors) != 1 || in.BGP.Neighbors[0].RemoteAS != "65001" || in.ISIS != nil {
		t.Errorf("main: %+v %+v", in.BGP, in.ISIS)
	}
	if len(in.OSPF.Interfaces) != 1 || in.OSPF.Interfaces[0].Name != "eth1" {
		t.Errorf("main ospf: %+v", in.OSPF)
	}
	vrf := in.VRFs[0]
	if vrf.BGP == nil || vrf.BGP.RouterID != "10.2.0.1" || len(vrf.BGP.Neighbors) != 1 || vrf.BGP.Neighbors[0].RemoteAS != "65002" {
		t.Errorf("vrf bgp: %+v", vrf.BGP)
	}
	if vrf.OSPF == nil || len(vrf.OSPF.Interfaces) != 1 || vrf.OSPF.Interfaces[0].Name != "eth2" || vrf.OSPF6 != nil {
		t.Errorf("vrf ospf: %+v %+v", vrf.OSPF, vrf.OSPF6)
	}
	if vrf.ISIS == nil || len(vrf.ISIS.Interfaces) != 1 {
		t.Errorf("vrf isis: %+v", vrf.ISIS)
	}
}

// input is the configuration a test made (mustCreate).
func input(t *testing.T, db *testRecs) Input {
	t.Helper()
	tt := testTrees[db]
	if tt == nil {
		return Input{Rec: recOf(db), Tree: datastore.New(schema.MustLoad())}
	}
	return Input{Rec: recOf(db), Tree: tt.tree.Clone()}
}

func recOf(db *testRecs) *records.Files { return db.rec }

// TestBuildDHCPInVRF: a prefix is served on an interface of its own VRF,
// never on one of another VRF with an address in it.
func TestBuildDHCPInVRF(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1, DhcpEnabled: true}
	mustCreate(t, db, &main)
	red := models.Vrf{InstanceID: main.ID, Name: "red", RouteTable: 10}
	mustCreate(t, db, &red)
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth1", Kind: "physical", Enabled: true, Ipv4Mode: "static", Addresses: models.StringList{"10.0.0.1/24"}})
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "eth2", Kind: "physical", Enabled: true, Ipv4Mode: "static", Vrf: "red", Addresses: models.StringList{"10.0.0.2/24"}})
	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "10.0.0.0/24"})
	mustJSON(t, db, "ipam", `{"vrf": [{"name": "red", "prefix": [{"prefix": "10.0.0.0/24", "dhcp-enabled": true, "dhcp-range-start": "10.0.0.150", "dhcp-range-end": "10.0.0.199"}]}]}`)

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	subs := doc.Instance("main").DHCP.Subnets
	if len(subs) != 1 || subs[0].Interface != "eth2" || subs[0].Gateway != "10.0.0.2" {
		t.Errorf("subnets = %+v", subs)
	}
}

func TestBuildIDS(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1}
	mustCreate(t, db, &main)
	guest := models.Instance{Name: "guest", FirewallID: 1, IdsEnabled: true, IdsHomeNet: models.StringList{"lan"}}
	mustCreate(t, db, &guest)
	mustCreate(t, db, &models.Interface{InstanceID: guest.ID, Name: "eth1", Kind: "physical", Enabled: true, Ipv4Mode: "static",
		Addresses: models.StringList{"192.168.5.1/24"}})
	mustCreate(t, db, &models.AddressObject{Name: "lan", Addresses: models.StringList{"192.168.5.0/24"}})
	mustCreate(t, db, &models.Rule{InstanceID: guest.ID, Chain: "forward", Action: "accept", Enabled: true, Ids: true})

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	if in := doc.Instance("main"); in.IDS != nil {
		t.Errorf("host ids %+v", in.IDS)
	}
	in := doc.Instance("guest")
	if in.IDS == nil || strings.Join(in.IDS.HomeNet, " ") != "192.168.5.0/24" {
		t.Errorf("guest ids %+v", in.IDS)
	}
	if len(in.Rules) != 1 || !in.Rules[0].IDS || len(in.IDSRules()) != 1 {
		t.Errorf("rules %+v", in.Rules)
	}
	// The ruleset is the host's setting, the default URL when unset.
	if r := doc.IDSRuleset; r == nil || r.URL != fwconfig.DefaultIDSRulesetURL {
		t.Errorf("ruleset %+v", doc.IDSRuleset)
	}
}

func TestBuildApps(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1, AppFailClosed: true}
	mustCreate(t, db, &main)
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Chain: "forward", Action: "accept", Enabled: true,
		Applications: models.StringList{"tls"}, OnUnknown: "accept"})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Chain: "forward", Action: "accept", Enabled: true, OnUnknown: "drop"})

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	in := doc.Instance("main")
	if !in.AppFailClosed || len(in.Rules) != 2 {
		t.Fatalf("instance %+v", in)
	}
	if r := in.Rules[0]; strings.Join(r.Applications, " ") != "tls" || r.OnUnknown != "accept" {
		t.Errorf("rule with applications %+v", r)
	}
	if r := in.Rules[1]; r.OnUnknown != "" {
		t.Errorf("rule without applications keeps on-unknown %+v", r)
	}
	if err := doc.Validate(); err != nil {
		t.Error(err)
	}
}

// The integrity checks' settings reach the document only when they are not
// the defaults, so an unchanged configuration builds the same document.
func TestBuildIntegrity(t *testing.T) {
	db := testDB(t)
	mustCreate(t, db, &models.Instance{Name: "main", IsDefault: true, FirewallID: 1})
	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Integrity != nil {
		t.Errorf("defaults: %+v", doc.Integrity)
	}
	mustJSON(t, db, "settings", `{"integrity-rendered-minutes": 15}`)
	if doc, err = Build(input(t, db), 2); err != nil || doc.Integrity == nil || doc.Integrity.RenderedMinutes != 15 || doc.Integrity.Off {
		t.Errorf("15 minutes: %+v %v", doc.Integrity, err)
	}
	mustJSON(t, db, "settings", `{"integrity-package-hours": 12}`)
	if doc, err = Build(input(t, db), 3); err != nil || doc.Integrity == nil || doc.Integrity.PackageHours != 12 {
		t.Errorf("12 hours: %+v %v", doc.Integrity, err)
	}
	mustJSON(t, db, "settings", `{"integrity-check": false}`)
	if doc, err = Build(input(t, db), 3); err != nil || doc.Integrity == nil || !doc.Integrity.Off {
		t.Errorf("off: %+v %v", doc.Integrity, err)
	}
}

// An IPAM range is matched by name in a filter rule (as its prefixes) and,
// with DHCP, is a pool of the prefix it is in, beside the prefix's own
// range or without one.
func TestBuildIpamRanges(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1, DhcpEnabled: true}
	mustCreate(t, db, &main)
	mustCreate(t, db, &models.Interface{InstanceID: main.ID, Name: "ens18", Kind: "physical", Enabled: true, Ipv4Mode: "static", Addresses: models.StringList{"192.168.1.1/24", "10.1.0.1/24"}})
	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "192.168.1.0/24"})
	mustCreate(t, db, &models.IpamPrefix{InstanceID: main.ID, Prefix: "10.1.0.0/24", DhcpEnabled: true, DhcpRangeStart: "10.1.0.100", DhcpRangeEnd: "10.1.0.199"})
	mustCreate(t, db, &models.IpamRange{InstanceID: main.ID, Name: "static", Start: "192.168.1.2", End: "192.168.1.19"})
	mustCreate(t, db, &models.IpamRange{InstanceID: main.ID, Name: "iot", Start: "192.168.1.20", End: "192.168.1.39", DhcpEnabled: true, Description: "IOT stuff"})
	mustCreate(t, db, &models.IpamRange{InstanceID: main.ID, Name: "lab", Start: "10.1.0.20", End: "10.1.0.29", DhcpEnabled: true})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Chain: "forward", SrcAddrs: models.StringList{"iot"}, Action: "drop", Enabled: true})

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	in := doc.Instance("main")
	if got := strings.Join(in.Rules[0].SrcAddrs, " "); got != "192.168.1.20/30 192.168.1.24/29 192.168.1.32/29" {
		t.Errorf("rule source %q", got)
	}
	subs := map[string]fwconfig.DHCPSubnet{}
	for _, s := range in.DHCP.Subnets {
		subs[s.Prefix] = s
	}
	if s := subs["192.168.1.0/24"]; s.RangeStart != "" || len(s.Pools) != 1 || s.Pools[0] != (fwconfig.DHCPPool{Start: "192.168.1.20", End: "192.168.1.39"}) || s.Gateway != "192.168.1.1" {
		t.Errorf("192.168.1.0/24: %+v", s)
	}
	if s := subs["10.1.0.0/24"]; s.RangeStart != "10.1.0.100" || len(s.Pools) != 1 || s.Pools[0].Start != "10.1.0.20" {
		t.Errorf("10.1.0.0/24: %+v", s)
	}
}

// A rule's role:name brings the role into the document, with its members
// and mapped directory groups; user:name stays as it is.
func TestBuildVPNRoles(t *testing.T) {
	db := testDB(t)
	main := models.Instance{Name: "main", IsDefault: true, FirewallID: 1}
	mustCreate(t, db, &main)
	alice := models.User{Username: "alice", Role: models.RoleViewer}
	bob := models.User{Username: "bob", Role: models.RoleViewer}
	mustCreate(t, db, &alice)
	mustCreate(t, db, &bob)
	sales := models.Role{Name: "sales"}
	other := models.Role{Name: "other"}
	mustCreate(t, db, &sales)
	mustCreate(t, db, &other)
	mustCreate(t, db, &models.RoleMember{RoleID: sales.ID, UserID: bob.ID, Level: "viewer"})
	mustCreate(t, db, &models.RoleMember{RoleID: other.ID, UserID: alice.ID, Level: "viewer"})
	mustCreate(t, db, &models.LdapRoleMapping{RoleID: sales.ID, GroupDn: "CN=Sales,DC=example,DC=com", Level: "viewer"})
	mustCreate(t, db, &models.Rule{InstanceID: main.ID, Chain: "forward", Action: "accept", Enabled: true, Counter: true,
		SrcAddrs: models.StringList{"user:alice", "role:sales"}})

	doc, err := Build(input(t, db), 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.Instance("main").Rules[0].SrcAddrs; strings.Join(got, " ") != "user:alice role:sales" {
		t.Errorf("rule's sources %v", got)
	}
	want := []fwconfig.VPNRole{{Name: "sales", Members: []string{"bob"}, Groups: []string{"CN=Sales,DC=example,DC=com"}}}
	if !reflect.DeepEqual(doc.VPNRoles, want) {
		t.Errorf("roles %+v", doc.VPNRoles)
	}
}
