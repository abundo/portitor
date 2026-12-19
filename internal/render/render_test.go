// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	dnsmgr "github.com/abundo/dnsmgr2/dnsmgr"
	"gopkg.in/yaml.v3"

	"github.com/abundo/portitor/internal/dhcpd"
	"github.com/abundo/portitor/internal/fwconfig"
)

func sampleBundle(t *testing.T) *Bundle {
	t.Helper()
	b, err := Render(fwconfig.SampleDocument(), Options{
		Paths:       DefaultPaths(),
		Units:       DefaultUnits(),
		AntiLockout: &AntiLockout{Port: 8443, SSHPort: 22, AllowFrom: []string{"192.168.1.0/24", "fd00:1::/64"}},
		DHCPDNS:     map[string]map[string][]string{"main": {"eth0": {"198.51.100.53"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustFile(t *testing.T, b *Bundle, path string) string {
	t.Helper()
	f := b.File(path)
	if f == nil {
		var paths []string
		for _, f := range b.Files {
			paths = append(paths, f.Path)
		}
		t.Fatalf("no file %s; have %v", path, paths)
	}
	return f.Content
}

func TestNftablesMain(t *testing.T) {
	nft := mustFile(t, sampleBundle(t), "/etc/nftables.d/portitor.nft")
	for _, want := range []string{
		"delete table inet firewall",
		`ip saddr 192.168.1.0/24 tcp dport { 22, 8443 } accept comment "anti-lockout"`,
		`ip6 saddr fd00:1::/64 tcp dport { 22, 8443 } accept comment "anti-lockout"`,
		`iifname "eth0" udp sport 67 udp dport 68 accept comment "auto: dhcp client"`,
		`iifname { "eth1", "eth1.20" } udp dport 67 accept`,
		`iifname { "eth1", "eth1.20", "wg0" } meta l4proto { tcp, udp } th dport 53 accept`,
		`udp dport 51820 accept comment "auto: wireguard wg0"`,
		`ip saddr 216.66.80.90 meta l4proto 41 accept comment "auto: 6in4 he0"`,
		`ip daddr 216.66.80.90 meta l4proto 41 accept comment "auto: 6in4 he0"`,
		"\tset tunnelbroker_ping {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t}\n",
		`ip daddr @tunnelbroker_ping icmp type echo-request accept comment "auto: tunnel broker ping"`,
		// eth1 has 464XLAT: its translated IPv4 comes in on n64-eth1.
		`iifname { "eth1", "n64-eth1" } oifname "eth0" counter accept comment "rule 1: LAN to Internet"`,
		"set rl_ssh_v4 {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\t\ttimeout 10m\n",
		// Over the limit is dropped before the rule.
		"\t\tiifname \"eth0\" tcp dport 22 update @rl_ssh_v4 { ip saddr limit rate over 4/minute burst 2 packets } counter name \"rl_ssh_drop\" drop comment \"rule 15: rate limit ssh\"\n" +
			"\t\tiifname \"eth0\" tcp dport 22 update @rl_ssh_v6 { ip6 saddr limit rate over 4/minute burst 2 packets } counter name \"rl_ssh_drop\" drop comment \"rule 15: rate limit ssh\"\n" +
			"\t\tiifname \"eth0\" tcp dport 22 counter accept comment \"rule 15: ssh, limited\"\n",
		"limit " + RateLimitKey("ping flood") + " {\n\t\trate over 10/second\n\t}",
		`icmp type echo-request limit name "` + RateLimitKey("ping flood") + `" counter name "` + RateLimitDropCounter("ping flood") + `" drop comment "rule 16: rate limit ping flood"`,
		`icmp type echo-request counter accept comment "rule 16"`,
		"\tcounter rl_updates_drop {\n\t}\n",
		"limit rl_updates {\n\t\trate over 500 kbytes/second\n\t}",
		"\t\tct mark and 0x00ffffff 2001 limit name \"rl_updates\" counter name \"rl_updates_drop\" drop comment \"rule 19: rate limit updates\"\n",
		`meta nfproto ipv6 ct mark and 0x00ffffff 2000 update @` + RateLimitSet("guest host", "ipv6") + ` { ct original ip6 saddr limit rate over 2 mbytes/second burst 1 mbytes } counter name "` + RateLimitDropCounter("guest host") + `" drop`,
		`oifname "eth0" counter name "rule_2000_orig" ct mark set 2000 accept comment "rule 17: guests, policed"`,
		`limit rl_cap {` + "\n\t\trate over 1250 kbytes/second burst 125 kbytes\n",
		// An input rule's connections are shaped where the firewall answers.
		"chain output {\n\t\ttype filter hook output priority filter; policy drop;\n\t\tct mark and 0x00ffffff 2001 limit name \"rl_updates\" counter name \"rl_updates_drop\" drop comment \"rule 19: rate limit updates\"\n\t\tct mark and 0x00ffffff 2002 meta mark 0 meta mark set 0x5301 comment \"rule 18: shaper shared\"\n",
		`iifname "eth1.20" oifname "eth0" tcp dport { 80, 443, 8883 } counter accept`,
		`iifname "lk-guest" oifname "eth0" counter accept`,
		`iifname "eth0" ip daddr 192.168.1.0/24 counter log prefix "forward rule 8 drop" group 64 drop comment "rule 8: no 'direct' access"`,
		"# rule 5 skipped: dmz has no enabled interfaces",
		`iifname { "eth1", "n64-eth1", "wg0" } counter accept comment "rule 10: trusted"`,
		`iifname "eth1.20" counter jump reject_pkt comment "rule 11"`,
		"\t\tcontinue comment \"'Outbound' is open\"\n",
		"\t\tcontinue comment \"group: admin\"\n",
		`iifname "eth0" meta nfproto ipv4 tcp dport 8443 counter dnat ip to 192.168.1.10:443 comment "nat 1: NAS"`,
		`oifname "eth0" meta nfproto ipv4 counter masquerade comment "nat 2: Internet sharing"`,
		`iifname != "eth0" fib daddr type local meta nfproto ipv4 tcp dport 8443 counter meta mark set 0x4870 dnat ip to 192.168.1.10:443 comment "nat 1: hairpin NAS"`,
		`meta mark 0x4870 counter masquerade comment "hairpin"`,
		"\tset crowdsec_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n",
		"\tset drop_v6 {\n\t\ttype ipv6_addr\n",
		// A rule with IP lists and addresses: one nft rule per operand.
		`iifname "eth0" ip saddr 198.51.100.0/24 counter drop comment "rule 12: blocklists"`,
		`iifname "eth0" ip saddr @crowdsec_v4 counter drop comment "rule 12: blocklists"`,
		`iifname "eth0" ip saddr @drop_v4 counter drop comment "rule 12: blocklists"`,
		`iifname "eth0" ip6 saddr @crowdsec_v6 counter drop comment "rule 12: blocklists"`,
		`oifname "eth0" ip daddr @drop_v4 counter jump reject_pkt comment "rule 13"`,
		"\tset A_admins_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { 192.168.1.20, 192.168.1.21 }\n\t}\n",
		"\tset A_admins_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { fd00:1::20 }\n\t}\n",
		"\tset A_servers_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge\n\t}\n",
		`iifname { "eth1", "n64-eth1" } ip saddr @A_admins_v4 ip daddr @A_servers_v4 counter accept comment "rule `,
		`iifname { "eth1", "n64-eth1" } ip saddr 192.168.1.99 ip daddr @A_servers_v4 counter accept comment "rule `,
		"type filter hook output priority filter; policy drop;",
		`counter accept comment "rule 14: allow all output"`,
		"}\ninclude \"/var/lib/portitor/iplists/crowdsec.nft\"\ninclude \"/var/lib/portitor/iplists/drop.nft\"\n",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing:\n  %s\nin:\n%s", want, nft)
		}
	}
	for _, unwanted := range []string{"ip6 saddr 198.51.100.0/24", "@drop_v6 counter jump", "@A_servers_v6 counter"} {
		if strings.Contains(nft, unwanted) {
			t.Errorf("unexpected %q in:\n%s", unwanted, nft)
		}
	}
	// Input rules are in the input chain, forward rules in forward.
	in := nft[strings.Index(nft, "chain input {"):strings.Index(nft, "chain forward {")]
	if !strings.Contains(in, "rule 6: ping") || strings.Contains(in, "rule 1:") {
		t.Errorf("rules in wrong chain:\n%s", in)
	}
}

// Port forwards are accepted after the rules, so a rule can drop what a
// DNAT would let in. In input, anti-lockout and the services' auto rules
// come before the rules.
func TestNftablesRuleOrder(t *testing.T) {
	nft := mustFile(t, sampleBundle(t), "/etc/nftables.d/portitor.nft")
	in := nft[strings.Index(nft, "chain input {"):strings.Index(nft, "chain forward {")]
	fwd := nft[strings.Index(nft, "chain forward {"):strings.Index(nft, "chain output {")]
	lockout := strings.Index(in, `"anti-lockout"`)
	lastAuto := strings.LastIndex(in, `comment "auto: `)
	firstRule := strings.Index(in, `comment "rule `)
	if lockout < 0 || lastAuto < 0 || firstRule < 0 || lockout > firstRule || lastAuto > firstRule {
		t.Errorf("input: anti-lockout at %d, auto rules up to %d, rules from %d:\n%s", lockout, lastAuto, firstRule, in)
	}
	lastRule := strings.LastIndex(fwd, `comment "rule `)
	dnat := strings.Index(fwd, `ct status dnat accept`)
	if lastRule < 0 || dnat < lastRule {
		t.Errorf("forward: last rule at %d, port forwards at %d:\n%s", lastRule, dnat, fwd)
	}
}

func TestProtoExprTCPUDP(t *testing.T) {
	for _, tc := range []struct{ ports, want string }{
		{"", "meta l4proto { tcp, udp }"},
		{"53,5353", "meta l4proto { tcp, udp } th dport { 53, 5353 }"},
	} {
		got := strings.Join(protoExpr("tcp,udp", tc.ports), " ")
		if got != tc.want {
			t.Errorf("ports %q: got %q, want %q", tc.ports, got, tc.want)
		}
	}
}

func TestServiceExpr(t *testing.T) {
	code := 4
	for _, tc := range []struct {
		s    fwconfig.ServiceMatch
		want string
	}{
		{fwconfig.ServiceMatch{}, ""},
		{fwconfig.ServiceMatch{Protocol: "tcp"}, "meta l4proto tcp"},
		{fwconfig.ServiceMatch{Protocol: "udp", DstPorts: "53,5353"}, "udp dport { 53, 5353 }"},
		{fwconfig.ServiceMatch{Protocol: "sctp", DstPorts: "5060", SrcPorts: "1024-65535"}, "sctp sport 1024-65535 sctp dport 5060"},
		{fwconfig.ServiceMatch{Protocol: "icmp"}, "meta l4proto icmp"},
		{fwconfig.ServiceMatch{Protocol: "icmp", ICMPType: "echo-request"}, "icmp type echo-request"},
		{fwconfig.ServiceMatch{Protocol: "icmpv6", ICMPType: "destination-unreachable", ICMPCode: &code}, "icmpv6 type destination-unreachable icmpv6 code 4"},
		{fwconfig.ServiceMatch{Protocol: "icmpv6"}, "meta l4proto ipv6-icmp"},
		{fwconfig.ServiceMatch{Protocol: "ip"}, ""},
		{fwconfig.ServiceMatch{Protocol: "ip", IPProtocol: 47}, "meta l4proto 47"},
	} {
		if got := strings.Join(serviceExpr(tc.s), " "); got != tc.want {
			t.Errorf("%+v: got %q, want %q", tc.s, got, tc.want)
		}
	}
}

// TestRuleServices checks that a rule becomes one nft rule per service
// match, and that a service of the other IP version is left out.
func TestRuleServices(t *testing.T) {
	var b strings.Builder
	in := &fwconfig.Instance{}
	writeRuleIn(&b, 0, fwconfig.Rule{Chain: "input", Family: "ipv4", Action: "accept", Services: []fwconfig.ServiceMatch{
		{Protocol: "tcp", DstPorts: "53"}, {Protocol: "udp", DstPorts: "53"}, {Protocol: "icmpv6"},
	}}, in, false)
	want := "\t\tmeta nfproto ipv4 tcp dport 53 counter accept comment \"rule 1\"\n" +
		"\t\tmeta nfproto ipv4 udp dport 53 counter accept comment \"rule 1\"\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

func TestNftablesGuestHasNoLockout(t *testing.T) {
	nft := mustFile(t, sampleBundle(t), "/etc/portitor/instances/guest/nftables.nft")
	if strings.Contains(nft, "anti-lockout") {
		t.Error("anti-lockout belongs to the default instance only")
	}
	if strings.Contains(strings.NewReplacer("set AUTO_", "", "label set ", "", "set "+IperfServerSet+" ", "").Replace(nft), "set ") || strings.Contains(nft, "include") {
		t.Error("the guest rules use no IP lists")
	}
	if !strings.Contains(nft, `oifname "lk-main" ip daddr 192.168.0.0/16 counter jump reject_pkt`) {
		t.Errorf("guest reject rule missing:\n%s", nft)
	}
}

// TestNftablesSyntax runs the rendered rulesets through `nft -c` in an
// unprivileged user+network namespace, when the host allows that.
func TestNftablesSyntax(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare not installed")
	}
	if out, err := exec.Command("unshare", "-rn", "nft", "list", "ruleset").CombinedOutput(); err != nil {
		t.Skipf("cannot run nft in a user namespace: %v %s", err, out)
	}
	// The rulesets include the IP lists' elements files, which the agent
	// writes: one with entries, one empty.
	paths := DefaultPaths()
	paths.StateDir = t.TempDir()
	for name, content := range map[string]string{
		"crowdsec": IPListElements("crowdsec", []netip.Prefix{
			netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32"),
		}),
		"drop": IPListElements("drop", nil),
	} {
		if err := os.MkdirAll(filepath.Dir(paths.IPListFile(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.IPListFile(name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// And the VPN sets' (agent vpnsets.go).
	for ref, content := range map[string]string{
		"user:alice":      VPNSetElements("user:alice", []netip.Addr{netip.MustParseAddr("10.8.0.2"), netip.MustParseAddr("fd00:8::2")}),
		"role:sales team": VPNSetElements("role:sales team", nil),
	} {
		if err := os.MkdirAll(filepath.Dir(paths.VPNSetFile(ref)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.VPNSetFile(ref), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Rules without and with IDs (named counters, connection marks).
	for _, doc := range []fwconfig.Document{fwconfig.SampleDocument(), withRuleIDs(fwconfig.SampleDocument()), fwconfig.SampleVRFDocument(), withHAConfig(fwconfig.SampleDocument()), withSynProxy(fwconfig.SampleDocument()), withDropIPOptions(fwconfig.SampleDocument()), withNormalize(fwconfig.SampleDocument()), withApps(fwconfig.SampleDocument()), withVPNRefs(fwconfig.SampleDocument())} {
		b, err := Render(doc, Options{Paths: paths, Units: DefaultUnits()})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range b.Files {
			if !strings.HasSuffix(f.Path, ".nft") {
				continue
			}
			path := filepath.Join(t.TempDir(), "rules.nft")
			if err := os.WriteFile(path, []byte(f.Content), 0o600); err != nil {
				t.Fatal(err)
			}
			// The ruleset refers to the interfaces only by name, and the
			// leading "delete table" needs the table to exist.
			if out, err := exec.Command("unshare", "-rn", "nft", "-c", "-f", path).CombinedOutput(); err != nil {
				t.Errorf("%s: nft -c failed: %v\n%s\n%s", f.Path, err, out, f.Content)
			}
		}
	}
}

// withRuleIDs numbers the rules of every instance from 1, as the database
// ids would (unique in the document).
func withRuleIDs(doc fwconfig.Document) fwconfig.Document {
	id := uint32(0)
	for i := range doc.Instances {
		for j := range doc.Instances[i].Rules {
			if r := &doc.Instances[i].Rules[j]; r.Kind != fwconfig.RuleKindComment {
				id++
				r.ID = id
			}
		}
	}
	return doc
}

// The services open to a subnet police every packet to them with their
// rate limit, before the established accept.
func TestNftablesServicePolicers(t *testing.T) {
	b, err := Render(fwconfig.SampleDocument(), Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	nft := mustFile(t, b, "/etc/nftables.d/portitor.nft")
	dns, ntp := RateLimitKey("dns server"), RateLimitKey("ntp clients")
	established := strings.Index(nft, "ct state established,related accept")
	for _, want := range []string{
		fmt.Sprintf(`iifname { "eth1", "eth1.20" } udp dport 67 limit name %q counter name "%s_drop" drop comment "auto: dhcp server, rate limit dns server"`, dns, dns),
		fmt.Sprintf(`iifname "eth1" udp dport 547 limit name %q counter name "%s_drop" drop comment "auto: dhcpv6 server, rate limit dns server"`, dns, dns),
		fmt.Sprintf(`iifname { "eth1", "eth1.20", "wg0" } meta l4proto { tcp, udp } th dport 53 limit name %q counter name "%s_drop" drop`, dns, dns),
		fmt.Sprintf(`meta nfproto ipv4 iifname "eth1" udp dport 123 update @%s_v4 { ip saddr limit rate over 20/second } counter name "%s_drop" drop`, ntp, ntp),
		fmt.Sprintf(`meta nfproto ipv6 iifname "eth1" udp dport 123 update @%s_v6 { ip6 saddr limit rate over 20/second } counter name "%s_drop" drop`, ntp, ntp),
		fmt.Sprintf("\tlimit %s {\n\t\trate over 125 kbytes/second\n\t}\n", dns),
	} {
		i := strings.Index(nft, want)
		switch {
		case i < 0:
			t.Errorf("missing %q in\n%s", want, nft)
		case i > established && !strings.HasPrefix(want, "\tlimit"):
			t.Errorf("%q after the established accept", want)
		}
	}
}

func TestNftablesRuleCounters(t *testing.T) {
	doc := withRuleIDs(fwconfig.SampleDocument())
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	nft := mustFile(t, b, "/etc/nftables.d/portitor.nft")
	for _, want := range []string{
		"\tcounter rule_1_orig {\n\t}\n",
		"\tcounter rule_1_reply {\n\t}\n",
		`elements = { 1 : "rule_1_orig", `,
		`iifname { "eth1", "n64-eth1" } oifname "eth0" counter name "rule_1_orig" ct mark set 1 accept comment "rule 1: LAN to Internet"`,
		`iifname "eth1.20" counter name "rule_11_orig" jump reject_pkt comment "rule 11"`,
		// The services' policers (TestNftablesServicePolicers) come between.
		"policy drop;\n" + connCountRules + "\t\tiifname { \"eth1\", \"eth1.20\" } udp dport 67 limit name ",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q in\n%s", want, nft)
		}
	}
	// Only accept rules mark connections, so only they are in the maps.
	if strings.Contains(nft, `11 : "rule_11_orig"`) {
		t.Errorf("reject rule in the connection maps:\n%s", nft)
	}
	if n := strings.Count(nft, connCountRules); n != 3 {
		t.Errorf("connection count rules in %d chains, want 3", n)
	}
}

// A rule with NoCounter has no counters, in the chain or the maps.
func TestNftablesRuleNoCounter(t *testing.T) {
	doc := withRuleIDs(fwconfig.SampleDocument())
	doc.Instances[0].Rules[0].NoCounter = true
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	nft := mustFile(t, b, "/etc/nftables.d/portitor.nft")
	if strings.Contains(nft, "rule_1_") {
		t.Errorf("counters of a rule without them:\n%s", nft)
	}
	want := `iifname { "eth1", "n64-eth1" } oifname "eth0" ct mark set 1 accept comment "rule 1: LAN to Internet"`
	if !strings.Contains(nft, want) {
		t.Errorf("missing %q in\n%s", want, nft)
	}
}

func TestParseRuleCounter(t *testing.T) {
	if id, dir, ok := ParseRuleCounter(RuleCounter(42, CounterReply)); !ok || id != 42 || dir != CounterReply {
		t.Errorf("round trip: %d %q %v", id, dir, ok)
	}
	for _, bad := range []string{"rule_0_orig", "rule_x_orig", "rule_1_in", "rule_1", "foo", "rule_99999999999_orig"} {
		if _, _, ok := ParseRuleCounter(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestNftablesDropCounters(t *testing.T) {
	b, err := Render(fwconfig.SampleDocument(), Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	nft := mustFile(t, b, "/etc/nftables.d/portitor.nft")
	for _, want := range []string{
		"\tcounter drop_input_invalid {\n\t}\n",
		"\tcounter drop_output_policy {\n\t}\n",
		`ct state invalid counter name "drop_forward_invalid" drop`,
		// The policy counter is the chain's last rule.
		"counter name \"drop_input_policy\" comment \"no rule matched: policy drop\"\n\t}\n",
		"counter name \"drop_forward_policy\" ", // logged in the sample, see TestNftablesLogDrops
		"counter name \"drop_output_policy\" comment \"no rule matched: policy drop\"\n\t}\n",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q in\n%s", want, nft)
		}
	}
}

func TestNftablesLogBuiltin(t *testing.T) {
	// The sample logs, in instance main, the forward chain's policy drops,
	// the input chain's invalid drops and the DNS server's auto rule.
	b, err := Render(fwconfig.SampleDocument(), Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	nft := mustFile(t, b, "/etc/nftables.d/portitor.nft")
	for _, want := range []string{
		`counter name "drop_forward_policy" limit rate 10/second burst 20 packets log prefix "forward policy drop" group 64 comment "no rule matched: policy drop"`,
		// The log rules are separate, so packets over the limit are
		// still dropped or accepted.
		"\t\tct state invalid limit rate 10/second burst 20 packets log prefix \"input invalid drop\" group 64\n" +
			"\t\tct state invalid counter name \"drop_input_invalid\" drop\n",
		"th dport 53 limit rate 10/second burst 20 packets log prefix \"input auto accept dns server\" group 64\n" +
			"\t\tiifname { \"eth1\", \"eth1.20\", \"wg0\" } meta l4proto { tcp, udp } th dport 53 accept comment \"auto: dns server\"\n",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q in\n%s", want, nft)
		}
	}
	if n := strings.Count(nft, "limit rate 10/second"); n != 3 {
		t.Errorf("%d rate limited logs, want 3", n)
	}
}

func TestParseLogPrefix(t *testing.T) {
	for _, src := range []LogSource{
		{Chain: "forward", Builtin: BuiltinPolicy, Action: "drop"},
		{Chain: "output", Builtin: BuiltinInvalid, Action: "drop"},
		{Chain: "input", Builtin: BuiltinAuto, Service: "wireguard wg0", Action: "accept"},
		{Chain: "input", Rule: 8, Action: "reject"},
		{Chain: "output", Rule: 12, Action: "accept"},
	} {
		got, ok := ParseLogPrefix(LogPrefix(src))
		if !ok || got != src {
			t.Errorf("round trip %+v: %+v %v", src, got, ok)
		}
	}
	for _, bad := range []string{"", "nat policy drop", "input rule 0 drop", "input rule x drop", "input rule 3 log",
		"fw rule 8 drop: ", "input policy", "input invalid drop now", "input auto accept", "input other drop"} {
		if _, ok := ParseLogPrefix(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestParseDropCounter(t *testing.T) {
	if chain, reason, ok := ParseDropCounter(DropCounter("forward", DropPolicy)); !ok || chain != "forward" || reason != DropPolicy {
		t.Errorf("round trip: %q %q %v", chain, reason, ok)
	}
	if chain, reason, ok := ParseDropCounter(DropCounter("input", DropIPOptions)); !ok || chain != "input" || reason != DropIPOptions {
		t.Errorf("round trip: %q %q %v", chain, reason, ok)
	}
	if chain, reason, ok := ParseDropCounter(DropCounter(ChainPrerouting, DropRPF)); !ok || chain != ChainPrerouting || reason != DropRPF {
		t.Errorf("round trip: %q %q %v", chain, reason, ok)
	}
	for _, bad := range []string{"drop_nat_policy", "drop_prerouting_policy", "drop_input_rpf", "drop_input_x", "drop_input", "rule_1_orig", "drop__policy"} {
		if _, _, ok := ParseDropCounter(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// withDropIPOptions drops the IPv4 packets with options in input and
// forward of every instance.
func withDropIPOptions(doc fwconfig.Document) fwconfig.Document {
	for i := range doc.Instances {
		doc.Instances[i].DropIPOptions = []string{fwconfig.ChainInput, fwconfig.ChainForward}
	}
	return doc
}

func TestNftablesDropIPOptions(t *testing.T) {
	nft := mustFile(t, sampleBundle(t), "/etc/nftables.d/portitor.nft")
	if strings.Contains(nft, "hdrlength") || strings.Contains(nft, DropIPOptions) {
		t.Errorf("ip options dropped without the setting:\n%s", nft)
	}
	doc := withDropIPOptions(fwconfig.SampleDocument())
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	nft = mustFile(t, b, "/etc/nftables.d/portitor.nft")
	for _, c := range []struct{ chain, want string }{
		{"input", `ip hdrlength > 5 ip protocol != igmp counter name "drop_input_ip_options" drop comment "ip options"`},
		{"forward", `ip hdrlength > 5 counter name "drop_forward_ip_options" drop comment "ip options"`},
	} {
		if !strings.Contains(nft, "counter "+DropCounter(c.chain, DropIPOptions)+" {") {
			t.Errorf("%s: counter not declared", c.chain)
		}
		_, body, _ := strings.Cut(nft, "\tchain "+c.chain+" {\n")
		body, _, _ = strings.Cut(body, "\t}\n")
		drop, est := strings.Index(body, c.want), strings.Index(body, "ct state established,related accept")
		if drop < 0 || est < 0 || drop > est {
			t.Errorf("%s: want %q before the established accept in\n%s", c.chain, c.want, body)
		}
	}
	if strings.Contains(nft, DropCounter("output", DropIPOptions)) {
		t.Error("output drops ip options")
	}
}

// withNormalize clamps the MSS and checks the reverse path on some
// interfaces: by the route's MTU (eth0, wg0) or a fixed MSS (eth3, in VRF
// blue); eth0, eth1, the OpenVPN server and eth2, with a virtual router.
func withNormalize(doc fwconfig.Document) fwconfig.Document {
	for _, in := range []*fwconfig.Instance{doc.Instance("main"), doc.Instance("guest")} {
		for i := range in.Interfaces {
			ifc := &in.Interfaces[i]
			switch ifc.Name {
			case "eth0":
				ifc.MSSClamp, ifc.RPF = true, true
			case "wg0":
				ifc.MSSClamp = true
			case "eth3":
				ifc.MSSClamp, ifc.MSSClampValue = true, 1400
			case "eth1", "ovpn0", "eth2":
				ifc.RPF = true
			}
		}
	}
	return doc
}

func TestNftablesNormalize(t *testing.T) {
	nft := mustFile(t, sampleBundle(t), "/etc/nftables.d/portitor.nft")
	if strings.Contains(nft, MSSChain) || strings.Contains(nft, RPFChain) || strings.Contains(nft, DropRPF) {
		t.Errorf("normalized without the settings:\n%s", nft)
	}
	doc := withNormalize(fwconfig.SampleDocument())
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	chain := func(nft, name string) string {
		t.Helper()
		_, body, ok := strings.Cut(nft, "\tchain "+name+" {\n")
		if !ok {
			t.Fatalf("no chain %s in\n%s", name, nft)
		}
		body, _, _ = strings.Cut(body, "\t}\n")
		return body
	}
	main := mustFile(t, b, "/etc/nftables.d/portitor.nft")
	mss := chain(main, MSSChain)
	for _, want := range []string{
		`oifname "eth0" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu comment "mss clamp: eth0"`,
		`oifname "wg0" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu comment "mss clamp: wg0"`,
		// WireGuard's default MTU, 1420, less the headers.
		`iifname "wg0" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1380 tcp option maxseg size set 1380`,
		`iifname "wg0" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > 1360 tcp option maxseg size set 1360`,
	} {
		if !strings.Contains(mss, want) {
			t.Errorf("want %q in\n%s", want, mss)
		}
	}
	if strings.Contains(mss, `iifname "eth0"`) {
		t.Errorf("eth0's MTU is unknown, clamped coming in:\n%s", mss)
	}
	rpf := chain(main, RPFChain)
	for _, want := range []string{
		"type filter hook prerouting priority raw; policy accept;",
		fmt.Sprintf(`iifname { "eth0", "eth1", "ovpn0", %q } fib saddr . iif oif missing counter name "drop_prerouting_rpf" drop`, fwconfig.OpenVPNTCPDevice("ovpn0")),
	} {
		if !strings.Contains(rpf, want) {
			t.Errorf("want %q in\n%s", want, rpf)
		}
	}
	if !strings.Contains(main, "counter "+DropCounter(ChainPrerouting, DropRPF)+" {") {
		t.Error("rpf counter not declared")
	}

	guest := mustFile(t, b, DefaultPaths().Files(doc.Instance("guest")).Nftables)
	mss = chain(guest, MSSChain)
	for _, want := range []string{
		`oifname "eth3" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1400 tcp option maxseg size set 1400`,
		`meta sdifname "eth3" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > 1380 tcp option maxseg size set 1380`,
	} {
		if !strings.Contains(mss, want) {
			t.Errorf("want %q in\n%s", want, mss)
		}
	}
	rpf = chain(guest, RPFChain)
	for _, want := range []string{
		`iifname "eth2" fib saddr . iif oif missing`,
		`iifname "vrrp4-50-eth2" fib saddr oifname != "eth2" counter name "drop_prerouting_rpf" drop`,
		`iifname "vrrp6-50-eth2" fib saddr oifname != "eth2"`,
	} {
		if !strings.Contains(rpf, want) {
			t.Errorf("want %q in\n%s", want, rpf)
		}
	}
}

func TestWireGuard(t *testing.T) {
	b := sampleBundle(t)
	f := b.File("/etc/wireguard/wg0.conf")
	if f == nil || f.Mode != 0o600 || !f.Secret {
		t.Fatalf("wg0.conf: %+v", f)
	}
	for _, want := range []string{"ListenPort = 51820", "# phone", "AllowedIPs = 10.99.0.2/32",
		"# office", "Endpoint = office.example.org:51820", "AllowedIPs = 10.99.0.3/32, 192.168.50.0/24", "PersistentKeepalive = 25"} {
		if !strings.Contains(f.Content, want) {
			t.Errorf("missing %q in\n%s", want, f.Content)
		}
	}
	for _, r := range b.Redacted() {
		if strings.Contains(r.Content, "YEocP0e2o1WT5GlvBvQzVF7EeR6z9aCk8ZdZ5oPr1Wk=") {
			t.Errorf("%s: private key not redacted", r.Path)
		}
	}
}

func TestNamedConf(t *testing.T) {
	named := mustFile(t, sampleBundle(t), "/etc/bind/named.conf")
	for _, want := range []string{
		"listen-on port 53 { 127.0.0.1; 192.168.1.1; 192.168.20.1; 10.99.0.1; };",
		"listen-on-v6 port 53 { ::1; fd00:1::1; };",
		"allow-recursion { localhost; 192.168.1.0/24; fd00:1::/64; 192.168.20.0/24; 10.99.0.0/24; };",
		"forwarders { 9.9.9.9; };",
		`include "/etc/bind/named.conf.dnsmgr2";`,
		`directory "/var/cache/bind";`,
		`pid-file "/run/named/named.pid";`,
		`session-keyfile "/run/named/session.key";`,
		"dnssec-policy \"signed\" {\n\tkeys {\n\t\tksk lifetime unlimited algorithm ecdsap256sha256;\n\t\tzsk lifetime P90D algorithm ecdsap256sha256;\n\t};\n\tsignatures-validity 14d;\n};",
	} {
		if !strings.Contains(named, want) {
			t.Errorf("missing %q in\n%s", want, named)
		}
	}
}

func TestNamedConfForwardMode(t *testing.T) {
	in := &fwconfig.SampleDocument().Instances[0]
	dhcp := map[string][]string{"eth0": {"198.51.100.53"}, "eth9": {"203.0.113.53"}}
	for _, tc := range []struct {
		upstream, iface, mode string
		legacyDHCP            bool
		want                  string
	}{
		{"", "", "", false, "forwarders { 9.9.9.9; };\n\tforward first;"},
		{fwconfig.UpstreamForward, "", fwconfig.ForwardOnly, false, "forwarders { 9.9.9.9; };\n\tforward only;"},
		{fwconfig.UpstreamRoot, "", "", false, ""},
		{fwconfig.UpstreamDHCP, "eth0", "", false, "forwarders { 198.51.100.53; };\n\tforward first;"},
		{fwconfig.UpstreamDHCP, "eth1", "", false, ""}, // no lease yet
		// Documents from before Upstream.
		{"", "", fwconfig.ForwardOff, false, ""},
		{"", "", "", true, "forwarders { 9.9.9.9; 198.51.100.53; 203.0.113.53; };"},
	} {
		in.DNS.Upstream, in.DNS.DHCPInterface, in.DNS.ForwardMode, in.DNS.ForwardFromDHCP = tc.upstream, tc.iface, tc.mode, tc.legacyDHCP
		named := NamedConf(in, DefaultPaths(), dhcp)
		if tc.want == "" && strings.Contains(named, "forward") || !strings.Contains(named, tc.want) {
			t.Errorf("%+v:\n%s", tc, named)
		}
	}
	// No forwarders at all: BIND iterates from its root hints.
	in.DNS.Upstream, in.DNS.ForwardMode, in.DNS.Forwarders, in.DNS.ForwardFromDHCP = "", "", nil, false
	if named := NamedConf(in, DefaultPaths(), dhcp); strings.Contains(named, "forward") {
		t.Errorf("no forwarders:\n%s", named)
	}
}

func TestNamedConfDNSSECValidation(t *testing.T) {
	in := &fwconfig.SampleDocument().Instances[0]
	for mode, want := range map[string]string{
		"":                            "dnssec-validation auto;",
		fwconfig.DNSSECValidationAuto: "dnssec-validation auto;",
		fwconfig.DNSSECValidationNo:   "dnssec-validation no;",
	} {
		in.DNS.DNSSECValidation = mode
		if named := NamedConf(in, DefaultPaths(), nil); !strings.Contains(named, want) {
			t.Errorf("%q: missing %q in\n%s", mode, want, named)
		}
	}
}

func TestNftablesNAT64(t *testing.T) {
	doc := withRuleIDs(fwconfig.SampleDocument())
	in := &doc.Instances[0]
	in.Rules[0].RateLimit = "shared" // rule 1, eth1 to eth0: shaped
	nft := Nftables(in, nil, DefaultPaths())
	for _, want := range []string{
		// Packets to the prefix from eth1 get its mark, which chooses its
		// pool4 address in Jool; the translations coming back in on its
		// loop device lose it again.
		"\tchain prerouting_nat64 {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n" +
			"\t\tip6 daddr 64:ff9b::/96 iifname != \"eth1\" counter drop comment \"nat64\"\n" +
			"\t\tiifname \"eth1\" ip6 daddr 64:ff9b::/96 meta mark set 0x5000 comment \"nat64: eth1\"\n" +
			"\t\tiifname \"n64-eth1\" meta mark set 0 comment \"nat64 loop\"\n" +
			"\t\tct direction reply ct original ip saddr 192.0.0.0 jump nat64_reply\n\t}\n",
		// Jool takes the replies before forward: they are policed,
		// shaped and counted here.
		"\tchain nat64_reply {\n",
		"\t\tct mark and 0x00ffffff 1 meta mark 0 meta mark set 0x5301 comment \"rule 1: shaper shared\"\n",
		"\t\tct direction reply counter name ct mark and 0x00ffffff map @rule_reply\n\t}\n",
		"policy drop;\n\t\tiifname \"n64-eth1\" ip daddr 192.0.0.0 counter drop comment \"nat64 loop\"\n",
		`iifname { "eth1", "n64-eth1" } oifname "eth0" counter name "rule_1_orig" ct mark set 1 accept`,
		// The default pool is masqueraded after the NAT rules.
		"\t\tip saddr 192.0.0.0 oifname != \"n64-eth1\" counter masquerade comment \"nat64\"\n\t}\n}\n",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing:\n%s\nin:\n%s", want, nft)
		}
	}

	// A pool of the user's own is the NAT rules'.
	in.NAT64.Pool4 = []string{"198.18.0.0/24"}
	nft = Nftables(in, nil, DefaultPaths())
	if !strings.Contains(nft, "ct original ip saddr 198.18.0.0 jump") || strings.Contains(nft, `masquerade comment "nat64"`) {
		t.Errorf("own pool:\n%s", nft)
	}

	in.NAT64.Interfaces = nil
	nft = Nftables(in, nil, DefaultPaths())
	if !strings.Contains(nft, "\t\tip6 daddr 64:ff9b::/96 counter drop") || strings.Contains(nft, "n64-") {
		t.Errorf("no interfaces: all dropped:\n%s", nft)
	}
	in.NAT64 = nil
	if nft := Nftables(in, nil, DefaultPaths()); strings.Contains(nft, "nat64") {
		t.Errorf("nat64 off:\n%s", nft)
	}
}

func TestNamedConfDNS64(t *testing.T) {
	in := &fwconfig.SampleDocument().Instances[0]
	if named := NamedConf(in, DefaultPaths(), nil); !strings.Contains(named, "\tdns64 64:ff9b::/96 {\n\t};\n") {
		t.Errorf("missing dns64 in\n%s", named)
	}
	in.DNS.DNS64 = ""
	if named := NamedConf(in, DefaultPaths(), nil); strings.Contains(named, "dns64") {
		t.Errorf("dns64 off:\n%s", named)
	}
}

func TestNamedConfForwardOnlyZone(t *testing.T) {
	in := &fwconfig.SampleDocument().Instances[0]
	in.DNS.Zones = append(in.DNS.Zones, fwconfig.DNSZone{Name: "int.example.com", Type: fwconfig.ZoneForwardOnly, Forwarders: []string{"172.25.130.32", "172.25.130.33"}})
	named := NamedConf(in, DefaultPaths(), nil)
	for _, want := range []string{
		"zone \"int.example.com\" {\n\ttype forward;\n\tforward only;\n\tforwarders { 172.25.130.32; 172.25.130.33; };\n};",
		`validate-except { "int.example.com"; };`,
	} {
		if !strings.Contains(named, want) {
			t.Errorf("missing %q in\n%s", want, named)
		}
	}
	cfg, _ := DnsmgrConfig(in, DefaultPaths(), DefaultUnits())
	for _, z := range cfg.Dnsmgr2[0].Zones {
		if z.Name == "int.example.com" {
			t.Errorf("forward-only zone given to dnsmgr2")
		}
	}
}

func TestNamedConfQueryLog(t *testing.T) {
	in := &fwconfig.SampleDocument().Instances[0]
	if named := NamedConf(in, DefaultPaths(), nil); strings.Contains(named, "querylog") || strings.Contains(named, "logging") {
		t.Errorf("query log off:\n%s", named)
	}
	in.DNS.QueryLog = &fwconfig.DNSQueryLog{Types: []string{"A"}}
	named := NamedConf(in, DefaultPaths(), nil)
	for _, want := range []string{"querylog yes;", "category queries { portitor_queries; };"} {
		if !strings.Contains(named, want) {
			t.Errorf("missing %q in\n%s", want, named)
		}
	}
}

func TestNamedConfBlocklists(t *testing.T) {
	in := &fwconfig.SampleDocument().Instances[0]
	if named := NamedConf(in, DefaultPaths(), nil); strings.Contains(named, "response-policy") {
		t.Errorf("no blocklists:\n%s", named)
	}
	in.DNS.Blocklists = []fwconfig.DNSBlocklist{
		{Name: "tif", URLs: []string{"https://example.com/tif.txt"}, Action: fwconfig.BlocklistNXDomain},
		{Name: "oisd", URLs: []string{"https://example.com/rpz"}, Action: fwconfig.BlocklistLog},
	}
	in.DNS.BlocklistAllow = []string{"Example.com."}
	named := NamedConf(in, DefaultPaths(), nil)
	for _, want := range []string{
		"\tresponse-policy {\n\t\tzone \"_allow.rpz.invalid\" policy passthru;\n\t\tzone \"tif.rpz.invalid\" policy nxdomain;\n\t\tzone \"oisd.rpz.invalid\" policy disabled;\n\t} break-dnssec yes qname-wait-recurse no;\n};",
		"zone \"_allow.rpz.invalid\" {\n\ttype primary;\n\tfile \"/etc/bind/rpz-allow.db\";",
		"zone \"tif.rpz.invalid\" {\n\ttype primary;\n\tfile \"/var/cache/bind/portitor-rpz/tif.db\";\n\tallow-query { localhost; };",
	} {
		if !strings.Contains(named, want) {
			t.Errorf("missing %q in\n%s", want, named)
		}
	}
	allow := RPZAllowZone(in)
	if !Generated([]byte(allow)) || !strings.Contains(allow, "\nexample.com CNAME rpz-passthru.\n*.example.com CNAME rpz-passthru.\n") {
		t.Errorf("allow zone:\n%s", allow)
	}
	// A virtual firewall's downloads are in its own working directory,
	// which its unit mounts over named's.
	vf := fwconfig.Instance{Name: "guest"}
	if f := DefaultPaths().Files(&vf); f.RPZDir != "/var/cache/bind/guest/portitor-rpz" || f.RPZAllow != "/etc/portitor/instances/guest/rpz-allow.db" {
		t.Errorf("virtual firewall files: %s, %s", f.RPZDir, f.RPZAllow)
	}
}

func TestDnsmgrAndDHCP(t *testing.T) {
	b := sampleBundle(t)
	cfg := b.Dnsmgr["main"]
	// DHCP is not dnsmgr2's: the DHCP server's config is rendered in full.
	if len(cfg.Dnsmgr2) != 1 || len(cfg.Dnsmgr2[0].Zones) != 2 || len(cfg.Dnsmgr2[0].Prefixes) != 0 || cfg.Dnsmgr2[0].HostDhcpTemplate != "" {
		t.Fatalf("dnsmgr2 config: %+v", cfg.Dnsmgr2)
	}
	// home.arpa uses the "home" template; the reverse zone the built-in one.
	zones := cfg.Dnsmgr2[0].Zones
	if zones[0].DnsTemplate != "tpl-home" || zones[1].DnsTemplate != "firewall" {
		t.Errorf("zone templates: %+v", zones)
	}
	zt := cfg.DNS.ZoneTemplates["tpl-home"]
	if zt.SOA != "soa-home" || zt.DefaultTTL != "3600" || zt.DNSSECpolicy != "signed" ||
		len(zt.NS) != 1 || zt.NS[0].Value != "gw.home.arpa." {
		t.Errorf("zone template: %+v", zt)
	}
	if soa := cfg.DNS.SOATemplates["soa-home"]; soa.Mname != "gw.home.arpa." || soa.Rname != "hostmaster.home.arpa." || soa.Minimum != 3600 {
		t.Errorf("soa template: %+v", soa)
	}
	// Guest runs DHCP without DNS: no dnsmgr2 at all.
	if _, ok := b.Dnsmgr["guest"]; ok {
		t.Error("guest has DNS disabled but got a dnsmgr2 config")
	}
	if b.File("/etc/portitor/instances/guest/named.conf") != nil {
		t.Error("guest has DNS disabled but got a named.conf")
	}

	var records struct {
		Domains []struct {
			Name    string
			Records []map[string]any
		}
	}
	if err := json.Unmarshal([]byte(mustFile(t, b, "/etc/portitor/records.json")), &records); err != nil {
		t.Fatal(err)
	}
	if len(records.Domains) != 1 || records.Domains[0].Records[1]["mac"] != "02:00:00:00:00:10" {
		t.Errorf("records: %+v", records)
	}

	d := parseDHCPD(t, mustFile(t, b, "/etc/portitor/dhcpd/main/dhcpd.json"))
	if d.LeaseTime != 43200 || d.Domain != "home.arpa" || len(d.Subnets4) != 2 {
		t.Fatalf("dhcpd: %+v", d)
	}
	sn := d.Subnets4[0]
	if sn.Prefix.String() != "192.168.1.0/24" || sn.Interface != "eth1" || sn.ServerID.String() != "192.168.1.1" ||
		fmt.Sprint(sn.Pools) != "[{192.168.1.100 192.168.1.199}]" || sn.Router.String() != "192.168.1.1" ||
		fmt.Sprint(sn.DNS) != "[192.168.1.1]" || sn.V6OnlyPreferred != 1800 {
		t.Errorf("subnet: %+v", sn)
	}
	if len(sn.Reservations) != 1 || sn.Reservations[0].MAC != "02:00:00:00:00:10" ||
		sn.Reservations[0].Addr.String() != "192.168.1.10" || sn.Reservations[0].Hostname != "nas.home.arpa" {
		t.Errorf("reservations: %+v", sn.Reservations)
	}
	if s2 := d.Subnets4[1]; s2.Prefix.String() != "192.168.20.0/24" || s2.Interface != "eth1.20" || len(s2.Reservations) != 0 {
		t.Errorf("second subnet: %+v", s2)
	}
	// Guest runs DHCPv4 without a DNS server.
	if g := parseDHCPD(t, mustFile(t, b, "/etc/portitor/dhcpd/guest/dhcpd.json")); len(g.Subnets4) != 1 {
		t.Errorf("guest subnets: %+v", g.Subnets4)
	}
}

// parseDHCPD parses a rendered dhcpd.json, which starts with the mark.
func parseDHCPD(t *testing.T, conf string) *dhcpd.Config {
	t.Helper()
	if !Generated([]byte(conf)) {
		t.Errorf("dhcpd.json lacks the mark:\n%s", conf)
	}
	c, err := dhcpd.ParseConfig([]byte(conf))
	if err != nil {
		t.Fatalf("dhcpd.json: %v\n%s", err, conf)
	}
	return c
}

// Several DHCP prefixes on one interface are served together, per IP
// version, each with its own server id and reservations.
func TestDHCPSharedInterface(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	eth1 := &in.Interfaces[1]
	eth1.Addresses = append(eth1.Addresses, "192.168.2.1/24", "fd00:2::1/64")
	in.DHCP.Subnets = append(in.DHCP.Subnets,
		fwconfig.DHCPSubnet{Prefix: "192.168.2.0/24", Interface: "eth1", RangeStart: "192.168.2.100", RangeEnd: "192.168.2.199", Gateway: "192.168.2.1"},
		fwconfig.DHCPSubnet{Prefix: "fd00:2::/64", Interface: "eth1", RangeStart: "fd00:2::1000", RangeEnd: "fd00:2::1fff"},
	)
	in.RA[0].Prefixes = append(in.RA[0].Prefixes, fwconfig.RAPrefix{Prefix: "fd00:2::/64"})
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	d := parseDHCPD(t, mustFile(t, b, "/etc/portitor/dhcpd/main/dhcpd.json"))
	if got := d.Interfaces(false); fmt.Sprint(got) != "[eth1 eth1.20]" {
		t.Errorf("v4 interfaces %v", got)
	}
	if len(d.Subnets4) != 3 || d.Subnets4[1].Prefix.String() != "192.168.2.0/24" || d.Subnets4[1].ServerID.String() != "192.168.2.1" {
		t.Errorf("subnets4: %+v", d.Subnets4)
	}
	if len(d.Subnets4[0].Reservations) != 1 || len(d.Subnets4[1].Reservations) != 0 {
		t.Errorf("reservations stay with their subnet: %+v", d.Subnets4)
	}
	if len(d.Subnets6) != 2 || d.Subnets6[1].Prefix.String() != "fd00:2::/64" || d.Subnets6[1].Interface != "eth1" {
		t.Errorf("subnets6: %+v", d.Subnets6)
	}
}

func TestIPv6Services(t *testing.T) {
	b := sampleBundle(t)
	nft := mustFile(t, b, "/etc/nftables.d/portitor.nft")
	for _, want := range []string{
		`iifname "eth1" udp dport 547 accept comment "auto: dhcpv6 server"`,
		// A rule with both IPv4 and IPv6 addresses becomes one per version.
		`iifname "wg0" ip daddr 192.168.1.10 tcp dport 22 counter accept comment "rule 9: NAS ssh"`,
		`iifname "wg0" ip6 daddr fd00:1::10 tcp dport 22 counter accept comment "rule 9: NAS ssh"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing:\n  %s\nin:\n%s", want, nft)
		}
	}
	// The DHCPv4 server rule stays on the IPv4 subnets' interfaces.
	if !strings.Contains(nft, `iifname { "eth1", "eth1.20" } udp dport 67 accept`) {
		t.Errorf("dhcpv4 rule changed:\n%s", nft)
	}

	d := parseDHCPD(t, mustFile(t, b, "/etc/portitor/dhcpd/main/dhcpd.json"))
	// The router advertisements are the DHCP server's.
	if len(d.RA) != 1 {
		t.Fatalf("ra: %+v", d.RA)
	}
	ra := d.RA[0]
	if ra.Interface != "eth1" || !ra.Managed || !ra.Other || fmt.Sprint(ra.Prefixes) != "[{fd00:1::/64 true}]" ||
		fmt.Sprint(ra.RDNSS) != "[fd00:1::1]" || fmt.Sprint(ra.DNSSL) != "[home.arpa]" || ra.NAT64.String() != "64:ff9b::/96" {
		t.Errorf("ra: %+v", ra)
	}
	if len(d.Subnets6) != 1 || d.DUID == "" {
		t.Fatalf("subnets6: %+v", d)
	}
	sn := d.Subnets6[0]
	if sn.Prefix.String() != "fd00:1::/64" || sn.Interface != "eth1" || fmt.Sprint(sn.Pools) != "[{fd00:1::1000 fd00:1::1fff}]" || fmt.Sprint(sn.DNS) != "[fd00:1::1]" {
		t.Errorf("subnet: %+v", sn)
	}
	if len(sn.Reservations) != 1 || sn.Reservations[0].MAC != "02:00:00:00:00:10" ||
		sn.Reservations[0].Addr.String() != "fd00:1::10" || sn.Reservations[0].Hostname != "nas.home.arpa" {
		t.Errorf("reservations: %+v", sn.Reservations)
	}

	// The guest instance has no IPv6 services.
	if g := parseDHCPD(t, mustFile(t, b, "/etc/portitor/dhcpd/guest/dhcpd.json")); len(g.Subnets6) != 0 || g.DUID != "" || len(g.RA) != 0 {
		t.Errorf("guest got DHCPv6 or RAs: %+v", g)
	}
}

func TestNATPerFamily(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	in.NAT = append(in.NAT,
		// Source list mixes versions; the IPv4 target keeps the IPv4 part.
		fwconfig.NATRule{Kind: fwconfig.NATSNAT, OutInterfaces: []string{"wan"}, SrcAddrs: []string{"192.168.1.0/24", "fd00:1::/64"}, ToAddr: "198.51.100.7"},
		fwconfig.NATRule{Kind: fwconfig.NATMasquerade, OutInterfaces: []string{"wan"}, SrcAddrs: []string{"fd00:1::/64"}},
		fwconfig.NATRule{Kind: fwconfig.NATDNAT, InInterfaces: []string{"wan"}, Protocol: "tcp,udp", DstPorts: "53", ToAddr: "192.168.1.10", ToPort: 5300},
	)
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	nft := mustFile(t, b, "/etc/nftables.d/portitor.nft")
	for _, want := range []string{
		`oifname "eth0" ip saddr 192.168.1.0/24 counter snat ip to 198.51.100.7 comment "nat 3"`,
		`oifname "eth0" ip6 saddr fd00:1::/64 counter masquerade comment "nat 4"`,
		`iifname "eth0" meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 counter dnat ip to 192.168.1.10:5300 comment "nat 5"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing:\n  %s\nin:\n%s", want, nft)
		}
	}
	if strings.Contains(nft, "ip6 saddr fd00:1::/64 counter snat") {
		t.Error("snat to an IPv4 target must not match IPv6 sources")
	}
}

func TestNATCounters(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	in.NAT = append(in.NAT,
		fwconfig.NATRule{ID: 41, Kind: fwconfig.NATDNAT, InInterfaces: []string{"wan"}, Protocol: "tcp", DstPorts: "80", ToAddr: "192.168.1.10", Hairpin: true},
		fwconfig.NATRule{ID: 42, NoCounter: true, Kind: fwconfig.NATMasquerade, OutInterfaces: []string{"wan"}, SrcAddrs: []string{"fd00:1::/64"}},
	)
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	nft := mustFile(t, b, "/etc/nftables.d/portitor.nft")
	for _, want := range []string{
		"\tcounter nat_41 {\n\t}\n",
		`tcp dport 80 counter name "nat_41" dnat ip to 192.168.1.10 comment "nat 3"`,
		`counter name "nat_41" meta mark set 0x4870 dnat ip to 192.168.1.10 comment "nat 3: hairpin"`,
		`oifname "eth0" ip6 saddr fd00:1::/64 masquerade comment "nat 4"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing:\n  %s\nin:\n%s", want, nft)
		}
	}
	if strings.Contains(nft, "nat_42") {
		t.Error("a NAT rule without counter got one")
	}
	if id, ok := ParseNATCounter(NATCounter(41)); !ok || id != 41 {
		t.Errorf("ParseNATCounter = %d %v", id, ok)
	}
}

func TestRenderRejectsInvalid(t *testing.T) {
	doc := fwconfig.SampleDocument()
	doc.Instances[0].Interfaces[0].Name = "eth0\"; flush ruleset"
	if _, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()}); err == nil {
		t.Fatal("expected validation error")
	}
}

// dnsmgr2.yaml is the whole dnsmgr2 config (templates and zones in one
// file); loaded by dnsmgr2 itself it must equal what the agent syncs.
func TestDnsmgrYAMLRoundTrip(t *testing.T) {
	b := sampleBundle(t)
	for name, want := range b.Dnsmgr {
		path := filepath.Join(t.TempDir(), "dnsmgr2.yaml")
		if err := os.WriteFile(path, []byte(mustFile(t, b, filepath.Join(want.ConfigDir, "dnsmgr2.yaml"))), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := dnsmgr.LoadConfigFile(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// Compared as YAML: nil and empty lists load back the same.
		g, _ := yaml.Marshal(got)
		w, _ := yaml.Marshal(want)
		if string(g) != string(w) {
			t.Errorf("%s: dnsmgr2.yaml does not round-trip\ngot\n%s\nwant\n%s", name, g, w)
		}
	}
}

func TestIPListElements(t *testing.T) {
	var list []netip.Prefix
	for i := range 1500 {
		list = append(list, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24))
	}
	list = append(list, netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("2001:db8::/48"))
	got := IPListElements("bl", list)
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 4 || lines[0] != "# ip list bl: 1501 IPv4 and 1 IPv6 entries. Written by portitor-agent." {
		t.Fatalf("lines: %q", lines)
	}
	if !strings.HasPrefix(lines[1], "add element inet firewall bl_v4 { 10.0.0.0/24, ") || strings.Count(lines[1], ",") != 999 {
		t.Errorf("first chunk: %.80s...", lines[1])
	}
	if !strings.HasSuffix(lines[2], ", 192.0.2.7 }") {
		t.Errorf("second chunk ends %q", lines[2][len(lines[2])-40:])
	}
	if lines[3] != "add element inet firewall bl_v6 { 2001:db8::/48 }" {
		t.Errorf("v6: %q", lines[3])
	}
	want := "flush set inet firewall bl_v4\nflush set inet firewall bl_v6\ninclude \"/var/lib/portitor/iplists/bl.nft\"\n"
	if got := IPListReload("bl", DefaultPaths()); got != want {
		t.Errorf("reload:\n%s", got)
	}
}

func TestAutoInputRulesDHCPv6Client(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	in.Interfaces[0].DHCPv6 = true
	nft := Nftables(in, nil, Paths{})
	want := `iifname "eth0" udp sport 547 udp dport 546 accept comment "auto: dhcpv6 client"`
	if !strings.Contains(nft, want) {
		t.Errorf("no %q in\n%s", want, nft)
	}
}

func TestIperfServerRule(t *testing.T) {
	doc := fwconfig.SampleDocument()
	nft := Nftables(&doc.Instances[0], nil, Paths{})
	for _, want := range []string{
		"\tset iperf3_server {\n\t\ttype inet_service\n\t\tflags timeout\n\t}\n",
		`meta l4proto { tcp, udp } th dport @iperf3_server accept comment "auto: iperf3 server"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("no %q in\n%s", want, nft)
		}
	}
	want := "add element inet firewall iperf3_server { 5201 timeout 60s }\ndelete element inet firewall iperf3_server { 5201 }\nadd element inet firewall iperf3_server { 5201 timeout 60s }\n"
	if got := IperfServerOpen(5201); got != want {
		t.Errorf("open %q", got)
	}
}

func TestACMEHTTPRule(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	nft := Nftables(in, nil, Paths{})
	for _, want := range []string{
		"\tset acme_http {\n\t\ttype inet_service\n\t}\n",
		`iifname "eth0" tcp dport @acme_http accept comment "auto: acme http-01"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("no %q in\n%s", want, nft)
		}
	}
	in.Certificates = nil
	if nft := Nftables(in, nil, Paths{}); strings.Contains(nft, "acme_http") {
		t.Errorf("acme_http without certificates:\n%s", nft)
	}
	// An ACME proxy policy's HTTP-01 opens it on the policy's interface.
	in.ACMEProxy = &fwconfig.ACMEProxy{Port: 8555, Interfaces: []string{"eth1"}, Policies: []fwconfig.ACMEProxyPolicy{
		{Name: "web", Challenge: fwconfig.ChallengeHTTP01, Interface: "eth0"},
	}}
	nft = Nftables(in, nil, Paths{})
	for _, want := range []string{
		"\tset acme_http {\n\t\ttype inet_service\n\t}\n",
		`iifname "eth0" tcp dport @acme_http accept comment "auto: acme http-01"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("no %q in\n%s", want, nft)
		}
	}
}

func TestACMEProxyRule(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	in.ACMEProxy = &fwconfig.ACMEProxy{Port: 8555, Interfaces: []string{"eth1"}, Policies: []fwconfig.ACMEProxyPolicy{
		{Name: "lan", Sources: []string{"192.168.1.0/24", "fd00::/64"}},
	}}
	nft := Nftables(in, nil, Paths{})
	for _, want := range []string{
		"set AUTO_acme_proxy_clients_v4",
		`ip saddr @AUTO_acme_proxy_clients_v4 iifname "eth1" tcp dport 8555 accept comment "auto: acme proxy"`,
		`ip6 saddr @AUTO_acme_proxy_clients_v6 iifname "eth1" tcp dport 8555 accept comment "auto: acme proxy"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("no %q in\n%s", want, nft)
		}
	}
	// A policy without sources lets any client in.
	in.ACMEProxy.Policies = append(in.ACMEProxy.Policies, fwconfig.ACMEProxyPolicy{Name: "any"})
	nft = Nftables(in, nil, Paths{})
	if want := `iifname "eth1" tcp dport 8555 accept comment "auto: acme proxy"`; !strings.Contains(nft, want) || strings.Contains(nft, "acme_proxy_clients") {
		t.Errorf("want %q without the set in\n%s", want, nft)
	}
}

// The default instance's files are in the distribution's places, with
// named's standard names; a virtual firewall's are its own.
func TestDefaultInstanceLayout(t *testing.T) {
	b := sampleBundle(t)
	named := mustFile(t, b, "/etc/bind/named.conf")
	if strings.Contains(named, "controls { };") {
		t.Error("the default instance's named turns off rndc, which its distribution unit reloads with")
	}
	// Every instance's DHCP server is Portitor's, in Portitor's places.
	for _, name := range []string{"main", "guest"} {
		mustFile(t, b, "/etc/portitor/dhcpd/"+name+"/dhcpd.json")
	}
	if f := DefaultPaths().Files(&fwconfig.Instance{Name: "main", Default: true}); f.DHCPDSocket() != "/run/portitor/dhcpd/main/control.sock" || f.DHCPDState != "/var/lib/portitor/dhcpd/main" {
		t.Errorf("default dhcpd files %+v", f)
	}
	for _, f := range b.Files {
		if strings.HasPrefix(f.Path, "/etc/portitor/instances/main/") {
			t.Errorf("default instance file under instances/: %s", f.Path)
		}
		// records.json is JSON (no comments), read only by dnsmgr2.
		if filepath.Base(f.Path) != "records.json" && !Generated([]byte(f.Content)) {
			t.Errorf("%s does not start with the generated mark", f.Path)
		}
	}
	u := DefaultUnits()
	if got := u.Named(&fwconfig.Instance{Name: "main", Default: true}); got != "named.service" {
		t.Errorf("default named unit %s", got)
	}
	if got := u.DHCPD(&fwconfig.Instance{Name: "main", Default: true}); got != "portitor-dhcpd@main.service" {
		t.Errorf("default dhcpd unit %s", got)
	}
}

// TestIPListKey checks that any IP list name gives a set and file name
// nft and the file system take, and that plain names keep theirs.
func TestIPListKey(t *testing.T) {
	if got := IPListKey("crowdsec"); got != "crowdsec" {
		t.Errorf("plain name changed: %q", got)
	}
	for _, name := range []string{"Bad IPs", `drop" }`, "a/b", "Göteborg", "x"} {
		k := IPListKey(name)
		if !regexp.MustCompile(`^L[0-9a-f]{24}$`).MatchString(k) && k != name {
			t.Errorf("%q: key %q", name, k)
		}
	}
	if IPListKey("a b") == IPListKey("a  b") {
		t.Error("keys collide")
	}
}

func TestChronyConf(t *testing.T) {
	in := &fwconfig.SampleDocument().Instances[0]
	in.Default = true
	conf := ChronyConf(in, DefaultPaths().Files(in))
	for _, want := range []string{
		"server time.cloudflare.com iburst nts\npool 2.debian.pool.ntp.org iburst\n",
		"driftfile /var/lib/chrony/chrony.drift\n",
		"cmdport 0\n",
		"allow 192.168.1.0/24\nallow fd00:1::/64\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("default: missing %q in\n%s", want, conf)
		}
	}
	nft := Nftables(in, nil, DefaultPaths())
	if !strings.Contains(nft, `iifname "eth1" udp dport 123`) {
		t.Errorf("no ntp server rule in\n%s", nft)
	}

	in.Default = false
	in.NTP.Allow = nil
	conf = ChronyConf(in, DefaultPaths().Files(in))
	for _, want := range []string{"pidfile /tmp/chronyd.pid\n", "bindcmdaddress /run/portitor/chrony/main/chronyd.sock\n", "allow all\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("virtual firewall: missing %q in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "driftfile") {
		t.Errorf("virtual firewall: driftfile in\n%s", conf)
	}

	in.NTP.Interfaces = nil
	if conf := ChronyConf(in, DefaultPaths().Files(in)); strings.Contains(conf, "allow") {
		t.Errorf("no interfaces: serves:\n%s", conf)
	}
	if nft := Nftables(in, nil, DefaultPaths()); strings.Contains(nft, "ntp server") {
		t.Errorf("no interfaces: ntp server rule in\n%s", nft)
	}
}

func TestSnmpdConf(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	conf := SnmpdConf(in, "/etc/snmp/snmpd.conf.d")
	for _, want := range []string{
		"agentAddress udp:161,udp6:161\n",
		"sysLocation Server room 1\nsysContact noc@example.com\n",
		"rocommunity s3cret 192.168.1.0/24\nrocommunity6 s3cret fd00:1::/64\n",
		"createUser monitor SHA-256 authpass1 AES privpass1\nrouser -s usm monitor priv\n",
		"createUser ro SHA authpass2\nrouser -s usm ro auth\n",
		"\nincludeDir /etc/snmp/snmpd.conf.d\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	// The host's snmpd is portitor-config's AgentX master; a VF's isn't.
	agentx := "master agentx\nagentXSocket unix:/run/snmp-agentx/master\nagentXPerms 0660 0750 Debian-snmp portitor\n"
	if !in.Default || !strings.Contains(conf, agentx) {
		t.Errorf("default %v, AgentX missing:\n%s", in.Default, conf)
	}
	vf := *in
	vf.Default = false
	if strings.Contains(SnmpdConf(&vf, "/x"), "agentx") {
		t.Error("a VF's snmpd is an AgentX master")
	}
	nft := Nftables(in, nil, DefaultPaths())
	for _, want := range []string{"set AUTO_snmp_clients_v4", `ip saddr @AUTO_snmp_clients_v4 iifname "eth1" udp dport 161`, `ip6 saddr @AUTO_snmp_clients_v6 iifname "eth1" udp dport 161`} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q in\n%s", want, nft)
		}
	}

	b, err := Render(doc, Options{Paths: DefaultPaths()})
	if err != nil {
		t.Fatal(err)
	}
	f := DefaultPaths().Files(in)
	for _, file := range b.Redacted() {
		if file.Path != f.Snmpd {
			continue
		}
		if !file.Secret || file.Mode != 0o600 {
			t.Errorf("snmpd.conf secret %v mode %o", file.Secret, file.Mode)
		}
		for _, secret := range []string{"s3cret", "authpass", "privpass"} {
			if strings.Contains(file.Content, secret) {
				t.Errorf("redacted snmpd.conf holds %q:\n%s", secret, file.Content)
			}
		}
		if !strings.Contains(file.Content, "createUser monitor SHA-256 <redacted> AES <redacted>\n") {
			t.Errorf("redacted:\n%s", file.Content)
		}
	}

	in.SNMP.Allow = nil
	if conf := SnmpdConf(in, "/etc/snmp/snmpd.conf.d"); !strings.Contains(conf, "rocommunity s3cret default\nrocommunity6 s3cret default\n") {
		t.Errorf("no allow:\n%s", conf)
	}
	if nft := Nftables(in, nil, DefaultPaths()); !strings.Contains(nft, `iifname "eth1" udp dport 161 accept`) || strings.Contains(nft, "AUTO_snmp") {
		t.Errorf("no allow: rule in\n%s", nft)
	}
	in.SNMP.Interfaces = nil
	if nft := Nftables(in, nil, DefaultPaths()); strings.Contains(nft, "dport 161") {
		t.Errorf("no interfaces: snmp rule in\n%s", nft)
	}
}

func TestRsyslogConf(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	conf := RsyslogConf(in)
	for _, want := range []string{
		"module(load=\"imjournal\" StateFile=\"imjournal.state\" IgnorePreviousMessages=\"on\")\n",
		"if $syslogseverity <= 6 then {\n\taction(type=\"omfwd\" target=\"192.0.2.10\" port=\"514\" protocol=\"udp\" template=\"RSYSLOG_TraditionalForwardFormat\"\n",
		"if $syslogseverity <= 4 then {\n\taction(type=\"omfwd\" target=\"2001:db8::10\" port=\"6514\" protocol=\"tcp\" template=\"RSYSLOG_SyslogProtocol23Format\" TCP_Framing=\"octet-counted\"\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	nft := Nftables(in, nil, DefaultPaths())
	for _, want := range []string{
		`ip daddr 192.0.2.10 udp dport 514 accept comment "auto: syslog"`,
		`ip6 daddr 2001:db8::10 tcp dport 6514 accept comment "auto: syslog"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q in\n%s", want, nft)
		}
	}

	b, err := Render(doc, Options{Paths: DefaultPaths()})
	if err != nil {
		t.Fatal(err)
	}
	if b.File("/etc/rsyslog.conf") == nil {
		t.Error("no /etc/rsyslog.conf")
	}
	doc.Instances[0].Syslog = nil
	if b, err = Render(doc, Options{Paths: DefaultPaths()}); err != nil {
		t.Fatal(err)
	}
	if b.File("/etc/rsyslog.conf") != nil {
		t.Error("/etc/rsyslog.conf without syslog servers")
	}
}

// A rule's VRF members are matched by meta sdifname in input and forward,
// where the VRF device is the input interface: a rule naming members and
// other interfaces is two.
func TestRenderVRFMembers(t *testing.T) {
	nft := mustFile(t, sampleBundle(t), "/etc/portitor/instances/guest/nftables.nft")
	for _, want := range []string{
		`iifname { "eth2", "vrrp4-50-eth2", "vrrp6-50-eth2" } oifname "eth3" counter accept comment "rule 4: into the vrf"`,
		`meta sdifname "eth3" oifname "eth3" counter accept comment "rule 4: into the vrf"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q in\n%s", want, nft)
		}
	}
	if strings.Contains(nft, `"eth2", "eth3"`) {
		t.Error("eth3 matched by iifname")
	}
}

// Routing in a VRF: its own router blocks, staticd's BFD routes in a vrf
// block, its interfaces' OSPF and VRRP, and the ruleset's auto rules and
// VRF handling.
func TestRenderVRFRouting(t *testing.T) {
	b, err := Render(fwconfig.SampleVRFDocument(), Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	doc := fwconfig.SampleVRFDocument().Expand()
	in := doc.Instance("guest")
	frr := FRRConf(in)
	for _, want := range []string{
		"vrf blue\n ip route 10.30.0.0/16 172.16.3.9 bfd profile if-eth3\nexit-vrf\n!\n",
		"interface eth3\n ip ospf area 0.0.0.0\n ip ospf bfd\n ip ospf bfd profile if-eth3\n vrrp 3\n vrrp 3 ip 172.16.3.254\nexit\n",
		"router bgp 65010\n bgp router-id 10.255.0.2\n",
		"router bgp 65010 vrf blue\n bgp router-id 172.16.3.1\n",
		" neighbor 172.16.3.2 remote-as 65100\n neighbor 172.16.3.2 bfd\n neighbor 172.16.3.2 bfd profile if-eth3\n",
		" address-family ipv4 unicast\n  redistribute connected\n  neighbor 172.16.3.2 activate\n",
		"router ospf\n ospf router-id 10.255.0.2\n",
		"router ospf vrf blue\n ospf router-id 172.16.3.1\nexit\n",
	} {
		if !strings.Contains(frr, want) {
			t.Errorf("frr.conf lacks %q:\n%s", want, frr)
		}
	}
	if strings.Count(frr, "router ospf6") != 1 {
		t.Errorf("OSPFv3 in the VRF:\n%s", frr)
	}

	nft := mustFile(t, b, "/etc/portitor/instances/guest/nftables.nft")
	for _, want := range []string{
		// The VRF's interfaces (its virtual router's device too) by sdifname.
		`meta sdifname { "eth3", "vrrp4-3-eth3" } oifname { "eth3", "vrrp4-3-eth3" } counter accept comment "rule 4: into the vrf"`,
		`meta sdifname { "eth3", "vrrp4-3-eth3" } meta nfproto ipv4 meta l4proto 89 accept comment "auto: ospf"`,
		`meta sdifname { "eth3", "vrrp4-3-eth3" } meta l4proto 112 accept comment "auto: vrrp"`,
		"elements = { 10.255.0.1, 172.16.3.2 }",
		`iifname "blue" ct state new ct label set 1`,
		`oifname "blue" ct state untracked accept`,
		`oifname { "eth3", "vrrp4-3-eth3" } ct state new ct label set 1`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, nft)
		}
	}
}

// An instance with router advertisements and no DHCP runs the DHCP
// server's process for them.
func TestRAWithoutDHCP(t *testing.T) {
	doc := fwconfig.SampleDocument()
	doc.Instances[0].DHCP.Enabled = false
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	d := parseDHCPD(t, mustFile(t, b, "/etc/portitor/dhcpd/main/dhcpd.json"))
	if len(d.Subnets4)+len(d.Subnets6) != 0 || len(d.RA) != 1 {
		t.Fatalf("dhcpd.json: %+v", d)
	}
}
