// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/fwconfig"
)

// withApps gives the first instance's first forward accept rule TLS and
// HTTP, and its first input accept rule SSH accepting the unidentified.
func withApps(doc fwconfig.Document) fwconfig.Document {
	doc = withRuleIDs(doc)
	in := &doc.Instances[0]
	in.Rules = append([]fwconfig.Rule(nil), in.Rules...)
	done := map[string]bool{}
	for i := range in.Rules {
		r := &in.Rules[i]
		if r.Kind != "" || r.Action != fwconfig.ActionAccept || r.SynProxy != nil || done[r.Chain] {
			continue
		}
		switch r.Chain {
		case fwconfig.ChainForward:
			r.Applications, r.Services = []string{"tls", "http"}, nil
		case fwconfig.ChainInput:
			r.Applications, r.OnUnknown, r.Log, r.Services = []string{"ssh"}, fwconfig.OnUnknownAccept, true, nil
		default:
			continue
		}
		done[r.Chain] = true
	}
	return doc
}

func appRule(in *fwconfig.Instance, chain string) fwconfig.Rule {
	for _, r := range in.AppRules() {
		if r.Chain == chain {
			return r
		}
	}
	panic("no app rule in " + chain)
}

func TestAppRuleset(t *testing.T) {
	doc := withApps(fwconfig.SampleDocument())
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	in := &doc.Instances[0]
	fwd, inp := appRule(in, fwconfig.ChainForward), appRule(in, fwconfig.ChainInput)
	nft := Nftables(in, nil, DefaultPaths())
	for _, want := range []string{
		// The provisional accept, queued, TCP or UDP alone.
		fmt.Sprintf("meta l4proto { tcp, udp }"),
		fmt.Sprintf("ct mark set %#x queue num 100 bypass", AppPending|fwd.ID),
		// Stored, allowed, fallen through.
		fmt.Sprintf("ct mark %#x meta mark and 0x3f000000 != 0 ct mark set meta mark and 0x3f000000 or %#x", AppPending|fwd.ID, AppPending|fwd.ID),
		fmt.Sprintf("ct direction original ct mark and 0xc0ffffff == %#x ct mark and 0x3f000000 { 0x1000000, 0x2000000 } ct mark set ct mark xor 0xc0000000", AppPending|fwd.ID),
		fmt.Sprintf("ct mark and 0x3f000000 != 0 jump app_after_%d", fwd.ID),
		// SSH and unknown.
		fmt.Sprintf("ct mark and 0x3f000000 { 0x5000000, 0x3f000000 }"),
		// The queues.
		"chain prerouting_app {\n\t\ttype filter hook prerouting priority dstnat + 1; policy accept;\n\t\tct mark and 0xc0000000 == 0x80000000 queue num 100 bypass\n",
		"chain output_app {",
		// The fall-through chain ends in the app-drop, logged.
		fmt.Sprintf("chain app_after_%d {", fwd.ID),
		fmt.Sprintf("meta l4proto tcp counter name %q", RuleCounter(fwd.ID, CounterAppDrop)),
		"input rule ",
		ActionAppDrop,
		fmt.Sprintf("counter %s {", RuleCounter(inp.ID, CounterAppDrop)),
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q in\n%s", want, nft)
		}
	}
	// The app rules' stores come before established, in the chains they pass.
	for _, chain := range []string{"input", "forward", "output"} {
		body := nft[strings.Index(nft, "chain "+chain+" {"):]
		body = body[:strings.Index(body, "ct state established")]
		if !strings.Contains(body, "app: identified") || !strings.Contains(body, "meta mark set meta mark and 0xc0ffffff") {
			t.Errorf("%s: no app store before established:\n%s", chain, body)
		}
	}
	// Every read of ct mark as a rule id is masked: ct mark followed by a
	// bare number is only the app store's exact pending mark.
	for _, m := range regexp.MustCompile(`ct mark ([1-9]\d*|0 |\{)`).FindAllString(nft, -1) {
		t.Errorf("unmasked %q", m)
	}
	// Fail-closed: no bypass.
	in.AppFailClosed = true
	if nft := Nftables(in, nil, DefaultPaths()); strings.Contains(nft, "bypass") {
		t.Error("fail-closed still bypasses")
	}
	// No applications: none of it.
	plain := withRuleIDs(fwconfig.SampleDocument())
	if nft := Nftables(&plain.Instances[0], nil, DefaultPaths()); strings.Contains(nft, "app_") || strings.Contains(nft, "queue") {
		t.Error("app chains without applications")
	}
}

// TestAppFallThrough checks that the rules after a rule with applications
// are in its fall-through chain, taking the connection over, settled.
func TestAppFallThrough(t *testing.T) {
	in := &fwconfig.Instance{Name: "main", Default: true, Rules: []fwconfig.Rule{
		{ID: 1, Chain: "forward", Action: "accept", DstAddrs: []string{"10.0.0.5"}, Applications: []string{"tls"}},
		{ID: 2, Chain: "forward", Action: "accept", DstAddrs: []string{"10.0.0.5"}, Applications: []string{"ssh"}},
		{ID: 3, Chain: "input", Action: "accept"},
		{ID: 4, Chain: "forward", Action: "drop", SrcAddrs: []string{"192.0.2.0/24"}},
		{ID: 5, Chain: "forward", Action: "accept", Services: []fwconfig.ServiceMatch{{Protocol: "tcp", DstPorts: "22"}}},
	}}
	nft := Nftables(in, nil, DefaultPaths())
	body := nft[strings.Index(nft, "chain app_after_1 {"):]
	body = body[:strings.Index(body, "\t}\n")]
	for _, want := range []string{
		"ct mark and 0x3f000000 0x5000000 meta l4proto { tcp, udp } ip daddr 10.0.0.5 counter name \"rule_2_orig\" ct mark set ct mark and 0x3f000000 or 0x40000002 accept",
		"ip saddr 192.0.2.0/24 counter name \"rule_4_orig\" drop",
		"tcp dport 22 counter name \"rule_5_orig\" ct mark set ct mark and 0x3f000000 or 0x40000005 accept",
		"ct status dnat ct mark set ct mark and 0x3f000000 or 0x40000000 accept",
		"counter name \"rule_1_appdrop\" drop",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in\n%s", want, body)
		}
	}
	if strings.Contains(body, "rule_3_") || strings.Contains(body, "rule_1_orig") {
		t.Errorf("another chain's rule, or the rule itself, in\n%s", body)
	}
}

func TestSuricataApp(t *testing.T) {
	doc := withApps(fwconfig.SampleDocument())
	in := &doc.Instances[0]
	rules := SuricataAppRules(in)
	for _, want := range []string{
		"app-layer-protocol:tls; nfq_set_mark:0x1000000/0x3f000000; sid:9100001;",
		"app-layer-protocol:ssh; nfq_set_mark:0x5000000/0x3f000000;",
		// One no rule names: marked all the same, so it doesn't stay pending.
		"app-layer-protocol:smb; nfq_set_mark:0x9000000/0x3f000000;",
		"msg:\"portitor app unknown\"; app-layer-protocol:failed; nfq_set_mark:0x3f000000/0x3f000000; sid:9100063;",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules: missing %q in\n%s", want, rules)
		}
	}
	conf := SuricataAppConf(in, DefaultPaths().Files(in))
	for _, want := range []string{"%YAML 1.1\n---\n", "nfq:\n  mode: accept\n  fail-open: yes\n", "    tls:\n      enabled: yes\n", "rule-files:\n  - portitor-app.rules\n", "exception-policy: ignore", "    smb:\n      enabled: yes\n", "    modbus:\n      enabled: no\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("conf: missing %q in\n%s", want, conf)
		}
	}
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	f := DefaultPaths().Files(in)
	var found int
	for _, file := range b.Files {
		if file.Path == f.SuricataApp || file.Path == f.SuricataAppRules() {
			found++
		}
	}
	if found != 2 {
		t.Errorf("rendered %d of the application Suricata's 2 files", found)
	}
}

func TestAppDropLogPrefix(t *testing.T) {
	src := LogSource{Chain: "forward", Rule: 3, Action: ActionAppDrop}
	if got, ok := ParseLogPrefix(LogPrefix(src)); !ok || got != src {
		t.Errorf("got %+v %v", got, ok)
	}
	if _, ok := ParseLogPrefix("forward policy app-drop"); ok {
		t.Error("app-drop of the policy")
	}
	if id, dir, ok := ParseRuleCounter(RuleCounter(7, CounterAppDrop)); !ok || id != 7 || dir != CounterAppDrop {
		t.Error("app-drop counter")
	}
}
