// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/abundo/portitor/internal/fwconfig"
)

// Application matching (fwconfig/app.go, dev/design-app-id.md phase 2).
//
// ct mark holds the rule's id in its low 24 bits (RuleIDMask) and the
// application state in its top 8: AppPending while a rule with
// applications waits for Suricata, AppSettled once its application is
// decided, and the application's number (fwconfig.AppNumber) in AppMask.
// Everything that reads the mark as a rule id masks it.
//
// A rule with applications accepts a connection's first packet with its
// mark set to AppPending|id and queues it (AppQueue) to the instance's
// application Suricata instead of accepting it. Later packets of a pending
// connection are queued at prerouting and output (appQueueChains), before
// the filter chains. Suricata sets the application in the packet mark
// (meta mark, AppMask bits) of the packet it identifies it on, which
// passes the filter chain next: there the mark is stored in ct mark
// (writeApp), and on a packet in the original direction, which carries the
// first packet's interfaces, addresses and ports, decided: an allowed
// application settles the connection (no longer queued), any other jumps to
// app_after_<id>, the rules after the rule matched on that packet
// (fall-through), ending in the rule's app-drop.
const (
	RuleIDMask = uint32(fwconfig.MaxRuleID)
	AppMask    = uint32(0x3f000000)
	AppPending = uint32(0x80000000)
	AppSettled = uint32(0x40000000)
	appShift   = 24
)

// AppQueue is the NFQUEUE the pending connections go to; queues are per
// network namespace, so every instance's is the same number. The unit
// (deploy/systemd/portitor-suricata-app@.service) has it as -q.
const AppQueue = 100

// AppPriority is prerouting_app's priority: after NAT's, so that a reply
// comes to Suricata with the addresses the forward chain gave the original
// direction (a masqueraded reply's destination back to the client's), or
// Suricata sees each side of a NATed connection as a flow of its own and
// identifies nothing; after the policy routes' marks (their bits stay
// through Suricata, which sets AppMask's alone); before Jool (dstnat + 25).
const AppPriority = "dstnat + 1"

// AppOutputPriority is output_app's: an input rule's reply leaves with the
// firewall's own address until postrouting undoes a DNAT, as the input
// chain saw it.
const AppOutputPriority = "mangle + 2"

// ActionAppDrop is the log action of a connection dropped by application.
const ActionAppDrop = "app-drop"

// CounterAppDrop is a rule counter's direction for what its applications
// dropped (RuleCounter(id, CounterAppDrop)).
const CounterAppDrop = "appdrop"

// ruleMark is how a rule's mark is read: the id alone.
const ruleMark = "ct mark and 0x00ffffff"

func appBits(n int) uint32 { return uint32(n) << appShift }

// appSet renders the application numbers as ct mark bits.
func appSet(nums []int) string {
	vals := make([]string, len(nums))
	for i, n := range nums {
		vals[i] = fmt.Sprintf("%#x", appBits(n))
	}
	if len(vals) == 1 {
		return vals[0]
	}
	return "{ " + strings.Join(vals, ", ") + " }"
}

// appQueue is the queue statement: bypass (fail-open) unless the instance
// is fail-closed.
func appQueue(in *fwconfig.Instance) string {
	if in.AppFailClosed {
		return fmt.Sprintf("queue num %d", AppQueue)
	}
	return fmt.Sprintf("queue num %d bypass", AppQueue)
}

// appRulesOf are the rules with applications whose packets pass chain:
// input rules' replies pass output.
func appRulesOf(in *fwconfig.Instance, chain string) []fwconfig.Rule {
	var out []fwconfig.Rule
	for _, r := range in.AppRules() {
		if r.Chain == chain || (chain == fwconfig.ChainOutput && r.Chain == fwconfig.ChainInput) {
			out = append(out, r)
		}
	}
	return out
}

// writeApp stores the application Suricata marked a packet with in its
// connection's mark, decides the pending connections of the chain's rules
// on a packet in the original direction, and clears the application from
// the packet's mark, which the shapers and policy routes read. First in
// the input, forward and output chains.
func writeApp(b *strings.Builder, in *fwconfig.Instance, chain string) {
	rules := appRulesOf(in, chain)
	if len(rules) == 0 {
		return
	}
	for _, r := range rules {
		pending := AppPending | r.ID
		fmt.Fprintf(b, "\t\tct mark %#x meta mark and %#x != 0 ct mark set meta mark and %#x or %#x comment \"app: identified\"\n",
			pending, AppMask, AppMask, pending)
	}
	for _, r := range rules {
		if r.Chain != chain {
			continue
		}
		pending := AppPending | r.ID
		match := fmt.Sprintf("ct direction original ct mark and %#x == %#x", ^AppMask, pending)
		if allowed := r.AppAllowed(); len(allowed) > 0 {
			fmt.Fprintf(b, "\t\t%s ct mark and %#x %s ct mark set ct mark xor %#x comment \"app: allowed\"\n",
				match, AppMask, appSet(allowed), AppPending|AppSettled)
		}
		fmt.Fprintf(b, "\t\t%s ct mark and %#x != 0 jump %s\n", match, AppMask, appAfterChain(r.ID))
	}
	fmt.Fprintf(b, "\t\tmeta mark and %#x != 0 meta mark set meta mark and %#x\n", AppMask, ^AppMask)
}

func appAfterChain(id uint32) string { return fmt.Sprintf("app_after_%d", id) }

// appQueueChains queue the pending connections' packets to Suricata:
// at prerouting what comes in (forwarded, and to the firewall), at
// output the firewall's replies on an input rule's connections.
func appQueueChains(b *strings.Builder, in *fwconfig.Instance) {
	if !in.HasApps() {
		return
	}
	match := fmt.Sprintf("ct mark and %#x == %#x", AppPending|AppSettled, AppPending)
	fmt.Fprintf(b, "\tchain prerouting_app {\n\t\ttype filter hook prerouting priority %s; policy accept;\n", AppPriority)
	fmt.Fprintf(b, "\t\t%s %s\n\t}\n\n", match, appQueue(in))
	if len(appRulesOf(in, fwconfig.ChainOutput)) > 0 {
		fmt.Fprintf(b, "\tchain output_app {\n\t\ttype filter hook output priority %s; policy accept;\n", AppOutputPriority)
		fmt.Fprintf(b, "\t\t%s %s\n\t}\n\n", match, appQueue(in))
	}
}

// writeAppAfter writes the fall-through chain of each rule with
// applications: the rules after it in its chain, matched on the packet
// (one in the original direction, so the first packet's interfaces,
// addresses and ports), where an accept takes the connection over
// (writeRule's after), the port forwards' accept in forward, and last the
// rule's app-drop.
func writeAppAfter(b *strings.Builder, in *fwconfig.Instance) {
	idx := map[uint32]int{}
	n := 0
	for _, r := range in.Rules {
		if r.Kind == fwconfig.RuleKindComment {
			continue
		}
		n++
		idx[r.ID] = n
	}
	for _, r := range in.AppRules() {
		fmt.Fprintf(b, "\tchain %s {\n", appAfterChain(r.ID))
		after, pos := false, 0
		for _, t := range in.Rules {
			if t.Kind == fwconfig.RuleKindComment {
				continue
			}
			pos++
			if t.ID == r.ID {
				after = true
				continue
			}
			if after && t.Chain == r.Chain {
				writeRuleIn(b, pos-1, t, in, true)
			}
		}
		if r.Chain == fwconfig.ChainForward {
			fmt.Fprintf(b, "\t\tct status dnat ct mark set ct mark and %#x or %#x accept comment \"port forwards\"\n", AppMask, AppSettled)
		}
		line := []string{fmt.Sprintf("counter name %q", RuleCounter(r.ID, CounterAppDrop))}
		if r.Log {
			line = append(line, logStmt(LogSource{Chain: r.Chain, Rule: idx[r.ID], Action: ActionAppDrop}))
		}
		c := comment(fmt.Sprintf("rule %d", idx[r.ID]), "dropped by application")
		fmt.Fprintf(b, "\t\tmeta l4proto tcp %s reject with tcp reset %s\n", strings.Join(line, " "), c)
		fmt.Fprintf(b, "\t\t%s drop %s\n", strings.Join(line, " "), c)
		b.WriteString("\t}\n\n")
	}
}

// appRuleTail is the action of a rule with applications in its chain: the
// connection pending for it, queued. after: in a fall-through chain, where
// it takes the connection over if its application is identified as one it
// allows (appRuleMatch), settled.
func appRuleTail(in *fwconfig.Instance, r fwconfig.Rule, after bool) []string {
	if after {
		return []string{fmt.Sprintf("ct mark set ct mark and %#x or %#x", AppMask, AppSettled|r.ID), "accept"}
	}
	return []string{fmt.Sprintf("ct mark set %#x", AppPending|r.ID), appQueue(in)}
}

// appRuleMatch is what a rule with applications adds to its match: TCP or
// UDP when its services don't say (Suricata identifies those alone), and
// in a fall-through chain the identified application.
func appRuleMatch(r fwconfig.Rule, after bool) []string {
	var out []string
	if after {
		allowed := r.AppAllowed()
		if len(allowed) == 0 {
			allowed = []int{0} // matches nothing identified
		}
		out = append(out, fmt.Sprintf("ct mark and %#x %s", AppMask, appSet(allowed)))
	}
	if len(r.Services) == 0 {
		out = append(out, "meta l4proto { tcp, udp }")
	}
	return out
}

// Application matching's own Suricata (Units.SuricataApp), apart from the
// IDS's: NFQUEUE (the IDS reads NFLOG, and Suricata runs one capture mode).

// SuricataAppRulesFile is its generated rules, beside its suricata.yaml.
const SuricataAppRulesFile = "portitor-app.rules"

// suricataAppSIDBase numbers the generated rules: the sid of an
// application is this plus its number.
const suricataAppSIDBase = 9_100_000

// SuricataAppRules renders a rule per application in use, and one for
// those Suricata gave up on (unknown), each marking the packet.
func SuricataAppRules(in *fwconfig.Instance) string {
	b := &strings.Builder{}
	b.WriteString("# Generated by portitor-agent. Do not edit.\n")
	// Every application, not only the rules': a connection identified as
	// one no rule names must still be marked, or it stays pending, and so
	// accepted, for ever.
	apps := append(slices.Clone(fwconfig.Applications), "failed")
	for _, a := range apps {
		n := fwconfig.AppNumber(a)
		if a == "failed" {
			n = fwconfig.AppUnknownNumber
		}
		fmt.Fprintf(b, "pass ip any any -> any any (msg:\"portitor app %s\"; app-layer-protocol:%s; nfq_set_mark:%#x/%#x; sid:%d; rev:1;)\n",
			fwconfig.AppName(n), a, appBits(n), AppMask, suricataAppSIDBase+n)
	}
	return b.String()
}

// suricataAppDual are the suricata.yaml names of the applications whose
// parser has a TCP and a UDP switch.
var suricataAppDual = []string{"dns"}

// suricataAppOff are Suricata 7's parsers of protocols that are not
// fwconfig.Applications: off, so such a connection ends unknown (failed)
// rather than identified with no number to mark it by.
var suricataAppOff = []string{"modbus", "dnp3", "enip", "bittorrent-dht"}

// SuricataAppConf renders the application Suricata's suricata.yaml: NFQ in
// accept mode (it never drops: a verdict is the ruleset's), fail-open per
// the instance, the parsers of every application, no logs.
func SuricataAppConf(in *fwconfig.Instance, f InstanceFiles) string {
	b := &strings.Builder{}
	b.WriteString("# Generated by portitor-agent. Do not edit.\n%YAML 1.1\n---\n\n")
	b.WriteString(`vars:
  address-groups:
    HOME_NET: "any"
    EXTERNAL_NET: "any"

`)
	fmt.Fprintf(b, "default-log-dir: /tmp\ndefault-rule-path: %s\nrule-files:\n  - %s\n", filepath.Dir(f.SuricataApp), SuricataAppRulesFile)
	fmt.Fprintf(b, "reference-config-file: %s\n\n", SuricataReferenceConfig)
	failOpen := "yes"
	if in.AppFailClosed {
		failOpen = "no"
	}
	fmt.Fprintf(b, `logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes

outputs: []

stats:
  enabled: no

unix-command:
  enabled: no

host-mode: router
# A verdict is the ruleset's: Suricata accepts every packet, and never
# drops one on its own (an exception, an invalid stream).
exception-policy: ignore
stream:
  inline: no
  midstream: true
  checksum-validation: no

nfq:
  mode: accept
  fail-open: %s

app-layer:
  protocols:
`, failOpen)
	for _, a := range fwconfig.Applications {
		if slices.Contains(suricataAppDual, a) {
			fmt.Fprintf(b, "    %s:\n      tcp:\n        enabled: yes\n      udp:\n        enabled: yes\n", a)
			continue
		}
		fmt.Fprintf(b, "    %s:\n      enabled: yes\n", a)
	}
	for _, a := range suricataAppOff {
		fmt.Fprintf(b, "    %s:\n      enabled: no\n", a)
	}
	return b.String()
}
