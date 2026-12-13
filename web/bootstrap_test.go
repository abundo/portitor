// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/confview"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/models"
)

// applyAgent reports NICs and records the applied document.
type applyAgent struct {
	statusAgent
	applied *fwconfig.Document
}

func (f *applyAgent) Apply(_ context.Context, doc fwconfig.Document, _ int) (*agentapi.ApplyResult, error) {
	f.applied = &doc
	return &agentapi.ApplyResult{Generation: doc.Generation}, nil
}

// ifaceLabel returns the label of an interface in the database; the label
// stays there, so the applied document lacks it.
func ifaceLabel(t *testing.T, s *Server, name string) string {
	t.Helper()
	v, err := s.view(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range v.Interfaces {
		if i.Name == name {
			return i.Label
		}
	}
	t.Fatalf("no interface %s", name)
	return ""
}

func TestBootstrap(t *testing.T) {
	env := newEnv(t)
	fake := &applyAgent{statusAgent: statusAgent{nics: []agentapi.NICStatus{
		{Name: "enp1s0", Addresses: []string{}},
		{Name: "enp2s0", Addresses: []string{}},
	}}}
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
	opts := BootstrapOptions{
		AgentURL: "https://127.0.0.1:8443/", AgentToken: strings.Repeat("t", 43), AgentFingerprint: strings.Repeat("AB", 32),
		LAN: "enp2s0", Address: netip.MustParsePrefix("192.168.1.1/24"),
		Gateway: netip.MustParseAddr("192.168.1.254"), GUIPort: 443,
	}

	for _, bad := range []func(o *BootstrapOptions){
		func(o *BootstrapOptions) { o.Address = netip.MustParsePrefix("192.168.1.0/24") },
		func(o *BootstrapOptions) { o.Address = netip.MustParsePrefix("192.168.1.255/24") },
		func(o *BootstrapOptions) { o.Gateway = netip.MustParseAddr("10.0.0.1") },
		func(o *BootstrapOptions) { o.LAN = "eth0; reboot" },
		func(o *BootstrapOptions) { o.WAN = "enp2s0" },
		func(o *BootstrapOptions) { o.WAN = "enp1s0" }, // DHCP with a gateway
		func(o *BootstrapOptions) { o.WANAddress = netip.MustParsePrefix("198.51.100.2/24") },
		func(o *BootstrapOptions) {
			o.WAN, o.WANAddress = "enp1s0", netip.MustParsePrefix("192.168.1.2/25")
		},
		func(o *BootstrapOptions) { // the gateway must be on the static WAN
			o.WAN, o.WANAddress = "enp1s0", netip.MustParsePrefix("198.51.100.2/24")
		},
		func(o *BootstrapOptions) { o.Address = netip.Prefix{} }, // DHCP with a gateway
	} {
		o := opts
		bad(&o)
		if _, err := Bootstrap(context.Background(), env.srv, o); err == nil {
			t.Errorf("accepted %+v", o)
		}
	}
	o := opts
	o.LAN = "enp9s0"
	if _, err := Bootstrap(context.Background(), env.srv, o); err == nil || !strings.Contains(err.Error(), "no interface enp9s0") {
		t.Errorf("unknown interface: %v", err)
	}

	dep, err := Bootstrap(context.Background(), env.srv, opts)
	if err != nil {
		t.Fatal(err)
	}
	if dep.Status != "applied" || dep.Username != "bootstrap" {
		t.Errorf("deployment %+v", dep)
	}
	st, _ := env.srv.settings()
	if fw := firstFirewall(t, env); fw.AgentURL != "https://127.0.0.1:8443" || fw.AgentFingerprint != strings.Repeat("ab", 32) || fw.Generation != 1 || st.LastCommit != 1 {
		t.Errorf("firewall %+v, settings %+v", fw, st)
	}

	doc := fake.applied
	if doc == nil || len(doc.Instances) != 1 {
		t.Fatalf("applied %+v", doc)
	}
	in := doc.Instances[0]
	var lan *fwconfig.Interface
	for i := range in.Interfaces {
		if in.Interfaces[i].Name == "enp2s0" {
			lan = &in.Interfaces[i]
		}
	}
	if lan == nil || !lan.Enabled || !slices.Equal(lan.Addresses, []string{"192.168.1.1/24"}) {
		t.Errorf("LAN interface %+v", lan)
	}
	if len(in.Routes) != 1 || in.Routes[0].Gateway != "192.168.1.254" {
		t.Errorf("routes %+v", in.Routes)
	}
	var gui bool
	for _, r := range in.Rules {
		if r.Chain == fwconfig.ChainInput && slices.Equal(r.Services, []fwconfig.ServiceMatch{{Protocol: "tcp", DstPorts: "22," + strconv.Itoa(opts.GUIPort)}}) && slices.Equal(r.InInterfaces, []string{"enp2s0"}) {
			gui = true
		}
	}
	if !gui {
		t.Errorf("no GUI rule in %+v", in.Rules)
	}
	if l := ifaceLabel(t, env.srv, "enp2s0"); l != "LAN" {
		t.Errorf("LAN label %q", l)
	}
	for _, r := range in.Rules {
		if r.Chain == fwconfig.ChainForward {
			t.Errorf("forward rule without a WAN: %+v", r)
		}
	}
	if len(in.NAT) != 0 {
		t.Errorf("NAT without a WAN: %+v", in.NAT)
	}
	v := env.view()
	soa, tmpl, zone := v.DnsSoaTemplates[0], v.DnsTemplates[0], v.DnsZones[0]
	if soa.Name != "soa-1" || soa.Mname != "ns1.home.arpa" || soa.Rname != "unknown.home.arpa" || soa.Refresh != 86400 {
		t.Errorf("SOA template %+v", soa)
	}
	if tmpl.Name != "dns-1" || tmpl.SoaTemplateID != soa.ID ||
		!slices.Equal(tmpl.Nameservers, models.DnsNameserverList{{Name: "ns1.home.arpa", Address: "192.168.1.1"}}) {
		t.Errorf("DNS template %+v", tmpl)
	}
	if zone.Name != "home.arpa" || zone.DnsTemplateID == nil || *zone.DnsTemplateID != tmpl.ID {
		t.Errorf("zone %+v", zone)
	}
	var fw models.DnsRecord
	for _, r := range v.DnsRecords {
		if r.ZoneID == zone.ID && r.Name == "fw" {
			fw = r
		}
	}
	if fw.Type != "A" || fw.Value != "192.168.1.1" {
		t.Errorf("fw record %+v", fw)
	}
	lanIfc := env.ifaceRow(opts.LAN)
	if !lanIfc.DnsListen {
		t.Error("DNS does not listen on the static LAN")
	}

	if _, err := Bootstrap(context.Background(), env.srv, opts); err == nil {
		t.Error("a second bootstrap was accepted")
	}
}

func TestBootstrapWAN(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wanAddr string
		gateway string
		mode    string
		addrs   []string
		routes  int
	}{
		{"dhcp", "", "", fwconfig.ModeDHCP, nil, 0},
		{"static", "198.51.100.2/24", "198.51.100.1", fwconfig.ModeStatic, []string{"198.51.100.2/24"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newEnv(t)
			fake := &applyAgent{statusAgent: statusAgent{nics: []agentapi.NICStatus{
				{Name: "enp1s0", Addresses: []string{}},
				{Name: "enp2s0", Addresses: []string{}},
			}}}
			env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
			o := BootstrapOptions{
				AgentURL: "https://127.0.0.1:8443", AgentToken: strings.Repeat("t", 43), AgentFingerprint: strings.Repeat("ab", 32),
				LAN: "enp2s0", Address: netip.MustParsePrefix("192.168.1.1/24"), WAN: "enp1s0", GUIPort: 443,
			}
			if tc.wanAddr != "" {
				o.WANAddress = netip.MustParsePrefix(tc.wanAddr)
			}
			if tc.gateway != "" {
				o.Gateway = netip.MustParseAddr(tc.gateway)
			}
			if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
				t.Fatal(err)
			}
			in := fake.applied.Instances[0]
			var wan *fwconfig.Interface
			for i := range in.Interfaces {
				if in.Interfaces[i].Name == "enp1s0" {
					wan = &in.Interfaces[i]
				}
			}
			if wan == nil || !wan.Enabled || wan.IPv4Mode != tc.mode || !slices.Equal(wan.Addresses, tc.addrs) {
				t.Errorf("WAN interface %+v", wan)
			}
			if len(in.Routes) != tc.routes || (tc.routes == 1 && in.Routes[0].Gateway != tc.gateway) {
				t.Errorf("routes %+v", in.Routes)
			}
			if l := ifaceLabel(t, env.srv, "enp1s0"); l != "WAN" {
				t.Errorf("WAN label %q", l)
			}
			var ssh, forward, output bool
			for _, r := range in.Rules {
				switch {
				case r.Chain == fwconfig.ChainInput && r.Description == "management from the LAN" && strings.HasPrefix(r.Services[0].DstPorts, "22"):
					ssh = slices.Equal(r.InInterfaces, []string{"enp2s0"})
				case r.Chain == fwconfig.ChainForward:
					forward = r.Action == fwconfig.ActionAccept && len(r.Services) == 0 && len(r.SrcAddrs) == 0 && len(r.DstAddrs) == 0 &&
						slices.Equal(r.InInterfaces, []string{"enp2s0"}) && slices.Equal(r.OutInterfaces, []string{"enp1s0"})
				case r.Chain == fwconfig.ChainOutput:
					output = r.Action == fwconfig.ActionAccept && len(r.Services) == 0 && len(r.OutInterfaces) == 0
				}
			}
			if !ssh || !forward || !output {
				t.Errorf("ssh %v, forward %v, output %v: %+v", ssh, forward, output, in.Rules)
			}
			if len(in.NAT) != 1 || in.NAT[0].Kind != fwconfig.NATMasquerade || !slices.Equal(in.NAT[0].OutInterfaces, []string{"enp1s0"}) ||
				in.NAT[0].Protocol != "" || len(in.NAT[0].SrcAddrs) != 0 || len(in.NAT[0].DstAddrs) != 0 {
				t.Errorf("NAT %+v", in.NAT)
			}
		})
	}
}

func TestBootstrapReconfigure(t *testing.T) {
	env := newEnv(t)
	fake := &applyAgent{statusAgent: statusAgent{nics: []agentapi.NICStatus{
		{Name: "enp1s0", Addresses: []string{}},
		{Name: "enp2s0", Addresses: []string{}},
	}}}
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
	o := BootstrapOptions{
		AgentURL: "https://127.0.0.1:8443", AgentToken: strings.Repeat("t", 43), AgentFingerprint: strings.Repeat("ab", 32),
		LAN: "enp2s0", Address: netip.MustParsePrefix("192.168.1.1/24"), WAN: "enp1s0", GUIPort: 443,
	}
	if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
		t.Fatal(err)
	}
	iface := func(name string) *fwconfig.Interface {
		in := fake.applied.Instances[0]
		for i := range in.Interfaces {
			if in.Interfaces[i].Name == name {
				return &in.Interfaces[i]
			}
		}
		t.Fatalf("no interface %s", name)
		return nil
	}

	// LAN and WAN swapped, the WAN static; the agent settings are kept.
	r := BootstrapOptions{
		LAN: "enp1s0", Address: netip.MustParsePrefix("192.168.1.1/24"),
		WAN: "enp2s0", WANAddress: netip.MustParsePrefix("198.51.100.2/24"), Gateway: netip.MustParseAddr("198.51.100.1"),
		GUIPort: 443,
	}
	if _, err := Bootstrap(context.Background(), env.srv, r); err == nil {
		t.Fatal("accepted without the agent fingerprint and Reconfigure")
	}
	r.Reconfigure = true
	if _, err := Bootstrap(context.Background(), env.srv, r); err != nil {
		t.Fatal(err)
	}
	if fw := firstFirewall(t, env); fw.AgentFingerprint != strings.Repeat("ab", 32) {
		t.Errorf("agent settings changed: %+v", fw)
	}
	if lan := iface("enp1s0"); lan.IPv4Mode != fwconfig.ModeStatic || !slices.Equal(lan.Addresses, []string{"192.168.1.1/24"}) {
		t.Errorf("LAN %+v", lan)
	}
	if wan := iface("enp2s0"); wan.IPv4Mode != fwconfig.ModeStatic || !slices.Equal(wan.Addresses, []string{"198.51.100.2/24"}) {
		t.Errorf("WAN %+v", wan)
	}
	in := fake.applied.Instances[0]
	if len(in.Routes) != 1 || in.Routes[0].Gateway != "198.51.100.1" {
		t.Errorf("routes %+v", in.Routes)
	}
	var rules, forward int
	for _, r := range in.Rules {
		switch r.Chain {
		case fwconfig.ChainInput:
			rules++
			if !slices.Equal(r.InInterfaces, []string{"enp1s0"}) {
				t.Errorf("rule %+v", r)
			}
		case fwconfig.ChainForward:
			forward++
			if !slices.Equal(r.InInterfaces, []string{"enp1s0"}) || !slices.Equal(r.OutInterfaces, []string{"enp2s0"}) {
				t.Errorf("forward rule %+v", r)
			}
		}
	}
	if rules != 2 || forward != 1 {
		t.Errorf("%d input and %d forward rules: %+v", rules, forward, in.Rules)
	}
	if len(in.NAT) != 1 || !slices.Equal(in.NAT[0].OutInterfaces, []string{"enp2s0"}) {
		t.Errorf("NAT %+v", in.NAT)
	}
	if lan, wan := ifaceLabel(t, env.srv, "enp1s0"), ifaceLabel(t, env.srv, "enp2s0"); lan != "LAN" || wan != "WAN" {
		t.Errorf("labels %q %q", lan, wan)
	}

	// Back to a DHCP WAN: no default route, no WAN address.
	r.WANAddress, r.Gateway = netip.Prefix{}, netip.Addr{}
	if _, err := Bootstrap(context.Background(), env.srv, r); err != nil {
		t.Fatal(err)
	}
	if wan := iface("enp2s0"); wan.IPv4Mode != fwconfig.ModeDHCP || len(wan.Addresses) != 0 {
		t.Errorf("WAN %+v", wan)
	}
	if routes := fake.applied.Instances[0].Routes; len(routes) != 0 {
		t.Errorf("routes %+v", routes)
	}
}

func TestBootstrapLANDHCP(t *testing.T) {
	for _, tc := range []struct {
		name     string
		wan      string
		routeLAN bool
		noRoute  bool
	}{
		{"with WAN", "enp1s0", false, true},
		{"route from the LAN", "enp1s0", true, false},
		{"without WAN", "", false, false}, // the LAN lease brings the default route
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newEnv(t)
			fake := &applyAgent{statusAgent: statusAgent{nics: []agentapi.NICStatus{
				{Name: "enp1s0", Addresses: []string{}},
				{Name: "enp2s0", Addresses: []string{"192.168.1.5/24"}},
			}}}
			env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
			o := BootstrapOptions{
				AgentURL: "https://127.0.0.1:8443", AgentToken: strings.Repeat("t", 43), AgentFingerprint: strings.Repeat("ab", 32),
				LAN: "enp2s0", WAN: tc.wan, DefaultRouteLAN: tc.routeLAN, GUIPort: 443,
			}
			if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
				t.Fatal(err)
			}
			in := fake.applied.Instances[0]
			for _, ifc := range in.Interfaces {
				switch ifc.Name {
				case "enp2s0":
					// The imported static address is unassigned.
					if ifc.IPv4Mode != fwconfig.ModeDHCP || len(ifc.Addresses) != 0 || ifc.DHCPNoDefaultRoute != tc.noRoute {
						t.Errorf("LAN %+v", ifc)
					}
				case "enp1s0":
					if tc.wan != "" && (ifc.IPv4Mode != fwconfig.ModeDHCP || ifc.DHCPNoDefaultRoute != tc.routeLAN) {
						t.Errorf("WAN %+v", ifc)
					}
				}
			}
			if len(in.Routes) != 0 {
				t.Errorf("routes %+v", in.Routes)
			}
		})
	}
}

func TestBootstrapDHCPServer(t *testing.T) {
	env := newEnv(t)
	fake := &applyAgent{statusAgent: statusAgent{nics: []agentapi.NICStatus{{Name: "enp2s0", Addresses: []string{}}}}}
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
	o := BootstrapOptions{
		AgentURL: "https://127.0.0.1:8443", AgentToken: strings.Repeat("t", 43), AgentFingerprint: strings.Repeat("ab", 32),
		LAN: "enp2s0", Address: netip.MustParsePrefix("192.168.1.1/24"), GUIPort: 443,
		DHCPStart: netip.MustParseAddr("192.168.1.100"), DHCPEnd: netip.MustParseAddr("192.168.1.199"),
		DHCPDNS: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
	}
	for _, bad := range []struct{ start, end string }{
		{"192.168.1.200", "192.168.1.100"}, // backwards
		{"192.168.1.1", "192.168.1.10"},    // holds the LAN address
		{"192.168.2.10", "192.168.2.20"},   // outside the LAN
		{"192.168.1.10", "192.168.1.255"},  // broadcast
	} {
		b := o
		b.DHCPStart, b.DHCPEnd = netip.MustParseAddr(bad.start), netip.MustParseAddr(bad.end)
		if err := b.check(); err == nil {
			t.Errorf("%s-%s accepted", bad.start, bad.end)
		}
	}
	// The default route from the LAN needs DHCP there.
	if b := o; func() error { b.WAN, b.DefaultRouteLAN = "enp1s0", true; return b.check() }() == nil {
		t.Error("default route from a static LAN accepted")
	}
	if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
		t.Fatal(err)
	}
	subs := fake.applied.Instances[0].DHCP.Subnets
	if len(subs) != 1 || subs[0].Prefix != "192.168.1.0/24" || subs[0].Interface != "enp2s0" ||
		subs[0].RangeStart != "192.168.1.100" || subs[0].RangeEnd != "192.168.1.199" || subs[0].Gateway != "192.168.1.1" ||
		!slices.Equal(subs[0].DNSServers, []string{"1.1.1.1"}) || !fake.applied.Instances[0].DHCP.Enabled {
		t.Errorf("DHCP subnets %+v", subs)
	}
	if d := fake.applied.Instances[0].DHCP.DomainName; d != "home.arpa" {
		t.Errorf("DHCP domain %q", d)
	}
}

// Without a GUI port the management service is SSH alone, and the rules
// are the same.
func TestBootstrapNoGUIPort(t *testing.T) {
	env := newEnv(t)
	fake := &applyAgent{statusAgent: statusAgent{nics: []agentapi.NICStatus{
		{Name: "enp1s0", Addresses: []string{}},
		{Name: "enp2s0", Addresses: []string{}},
	}}}
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
	o := BootstrapOptions{AgentURL: "https://192.168.1.1:8443", AgentToken: strings.Repeat("t", 43), AgentFingerprint: strings.Repeat("ab", 32),
		LAN: "enp2s0", Address: netip.MustParsePrefix("192.168.1.1/24"), WAN: "enp1s0"}
	if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
		t.Fatal(err)
	}
	if fw := firstFirewall(t, env); fw.AgentURL != "https://192.168.1.1:8443" {
		t.Errorf("agent URL %q", fw.AgentURL)
	}
	if mgmt := rows(env, func(v *confview.View) []models.Service { return v.Services }, func(s *models.Service) bool { return s.Name == "portitor-mgmt" }); len(mgmt) != 1 || len(mgmt[0].Ports) != 1 || mgmt[0].Ports[0].DstLo != 22 {
		t.Errorf("management service: %+v", mgmt)
	}
	in := fake.applied.Instances[0]
	var input, forward int
	for _, r := range in.Rules {
		switch r.Chain {
		case fwconfig.ChainInput:
			input++
		case fwconfig.ChainForward:
			forward++
		}
	}
	if input != 2 || forward != 1 || len(in.NAT) != 1 {
		t.Errorf("rules %+v, NAT %+v", in.Rules, in.NAT)
	}
}

// The host's resolver follows the DHCP WAN's lease, with the servers given
// until it has one; a reconfigure to a static WAN keeps only the servers.
func TestBootstrapResolver(t *testing.T) {
	env := newEnv(t)
	fake := &applyAgent{statusAgent: statusAgent{nics: []agentapi.NICStatus{
		{Name: "enp1s0", Addresses: []string{}},
		{Name: "enp2s0", Addresses: []string{}},
	}}}
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
	o := BootstrapOptions{
		AgentURL: "https://127.0.0.1:8443", AgentToken: strings.Repeat("t", 43), AgentFingerprint: strings.Repeat("ab", 32),
		LAN: "enp2s0", Address: netip.MustParsePrefix("192.168.1.1/24"), WAN: "enp1s0", GUIPort: 443,
		ResolverDHCP: true, ResolverDNS: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
	}
	if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
		t.Fatal(err)
	}
	r := fake.applied.Instances[0].Resolver
	if r == nil || r.DHCPInterface != "enp1s0" || !slices.Equal(r.Servers, []string{"1.1.1.1"}) {
		t.Fatalf("resolver %+v", r)
	}

	o.Reconfigure, o.AgentFingerprint, o.ResolverDHCP = true, "", false
	o.WANAddress, o.Gateway = netip.MustParsePrefix("198.51.100.2/24"), netip.MustParseAddr("198.51.100.1")
	if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
		t.Fatal(err)
	}
	r = fake.applied.Instances[0].Resolver
	if r == nil || r.DHCPInterface != "" || !slices.Equal(r.Servers, []string{"1.1.1.1"}) {
		t.Fatalf("resolver after a static WAN %+v", r)
	}

	o.ResolverDHCP = true
	if _, err := Bootstrap(context.Background(), env.srv, o); err == nil || !strings.Contains(err.Error(), "neither the WAN nor the LAN uses DHCP") {
		t.Errorf("DHCP resolver without a DHCP interface: %v", err)
	}
}

// Servers alone leave dns-from-dhcp as it is: the DNS server's upstream may use it.
func TestBootstrapResolverServersKeepFlag(t *testing.T) {
	env := newEnv(t)
	fake := &applyAgent{statusAgent: statusAgent{nics: []agentapi.NICStatus{
		{Name: "enp1s0", Addresses: []string{}},
		{Name: "enp2s0", Addresses: []string{}},
	}}}
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
	o := BootstrapOptions{
		AgentURL: "https://127.0.0.1:8443", AgentToken: strings.Repeat("t", 43), AgentFingerprint: strings.Repeat("ab", 32),
		LAN: "enp2s0", Address: netip.MustParsePrefix("192.168.1.1/24"), WAN: "enp1s0", GUIPort: 443,
		ResolverDHCP: true,
	}
	if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
		t.Fatal(err)
	}
	o.Reconfigure, o.AgentFingerprint, o.ResolverDHCP = true, "", false
	o.ResolverDNS = []netip.Addr{netip.MustParseAddr("9.9.9.9")}
	if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
		t.Fatal(err)
	}
	v, err := env.srv.view(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range v.Interfaces {
		if i.Name == "enp1s0" && !i.DnsFromDhcp {
			t.Errorf("dns-from-dhcp was cleared by a resolver with servers only")
		}
	}
}

// The manager's host: SSH, portitor-config and portitor-manager from the
// management network, portitor-manager alone from the portal LAN (which has
// the default route), no DNS, DHCP, forwarding or NAT.
func TestBootstrapManager(t *testing.T) {
	env := newEnv(t)
	fake := &applyAgent{statusAgent: statusAgent{nics: []agentapi.NICStatus{
		{Name: "mgmt", Addresses: []string{}},
		{Name: "lan", Addresses: []string{}},
	}}}
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
	o := BootstrapOptions{AgentURL: "https://127.0.0.1:8443", AgentToken: strings.Repeat("t", 43), AgentFingerprint: strings.Repeat("ab", 32),
		LAN: "mgmt", Address: netip.MustParsePrefix("10.0.0.7/24"), GUIPort: 8444,
		Manager: true, ManagerPort: 443, Portal: "lan", PortalAddress: netip.MustParsePrefix("192.168.1.7/24"),
		PortalDefaultRoute: true, Gateway: netip.MustParseAddr("192.168.1.1")}
	if _, err := Bootstrap(context.Background(), env.srv, o); err != nil {
		t.Fatal(err)
	}
	svc := func(name string) []int {
		var ports []int
		for _, s := range rows(env, func(v *confview.View) []models.Service { return v.Services }, func(s *models.Service) bool { return s.Name == name }) {
			for _, p := range s.Ports {
				ports = append(ports, p.DstLo)
			}
		}
		return ports
	}
	if p := svc("portitor-mgmt"); !slices.Equal(p, []int{22, 8444, 443}) {
		t.Errorf("management ports %v", p)
	}
	if p := svc("portitor-manager-gui"); !slices.Equal(p, []int{443}) {
		t.Errorf("manager ports %v", p)
	}
	if l := ifaceLabel(t, env.srv, "mgmt"); l != "Management" {
		t.Errorf("mgmt label %q", l)
	}
	in := fake.applied.Instances[0]
	inputs := map[string]bool{}
	for _, r := range in.Rules {
		if r.Chain == fwconfig.ChainForward {
			t.Errorf("forward rule %+v", r)
		}
		if r.Chain == fwconfig.ChainInput {
			inputs[r.Description] = true
		}
	}
	for _, d := range []string{"management from the LAN", "portitor-manager from the portal LAN", "ping from the portal LAN"} {
		if !inputs[d] {
			t.Errorf("no input rule %q: %v", d, inputs)
		}
	}
	if len(in.NAT) != 0 || len(in.DNS.ListenInterfaces) != 0 {
		t.Errorf("NAT %+v, DNS on %v", in.NAT, in.DNS.ListenInterfaces)
	}
	if len(in.Routes) != 1 || in.Routes[0].Gateway != "192.168.1.1" {
		t.Errorf("routes %+v", in.Routes)
	}

	bad := []BootstrapOptions{
		{LAN: "mgmt", AgentFingerprint: "x", Manager: true, ManagerPort: 443, WAN: "lan"},
		{LAN: "mgmt", AgentFingerprint: "x", Manager: true, ManagerPort: 443, GUIPort: 443},
		{LAN: "mgmt", AgentFingerprint: "x", Manager: true, ManagerPort: 443, Portal: "mgmt"},
		{LAN: "mgmt", AgentFingerprint: "x", ManagerPort: 443},
	}
	for _, b := range bad {
		if err := b.check(); err == nil {
			t.Errorf("accepted %+v", b)
		}
	}
}
