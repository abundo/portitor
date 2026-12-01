// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import "slices"

// Application matching (dev/design-app-id.md, phase 2): an input or
// forward accept rule with Applications accepts a TCP or UDP connection
// provisionally on its first packet and queues it (NFQUEUE) to the
// instance's own Suricata for application matching (render.Units.SuricataApp,
// apart from the IDS's), which marks the packet it identifies the
// application protocol on. The ruleset keeps the application in the top
// bits of ct mark (render.AppMask) and decides on the next packet in the
// original direction: an application the rule allows settles the
// connection; any other falls through to the rules after it, and to an
// app-drop when none of them takes it.

// Applications are what a rule's Applications may name: the application
// protocols Suricata 7's parsers detect, and AppUnknown. Their number in
// ct mark is their place in this list plus one; never reorder it, append
// (a number in a live connection's mark would change meaning). At most 62.
var Applications = []string{
	"tls", "http", "http2", "dns", "ssh", "smtp", "imap", "ftp", "smb", "dcerpc",
	"nfs", "krb5", "snmp", "sip", "rdp", "quic", "mqtt", "ntp", "tftp", "ike",
	"pgsql", "rfb", "dhcp", "telnet",
}

// AppUnknown names the connections Suricata could not identify: it gave
// up on them (app-layer-protocol:failed). Number AppUnknownNumber.
const AppUnknown = "unknown"

// AppUnknownNumber is AppUnknown's number, the highest of the 6 bits.
const AppUnknownNumber = 63

// AppNumber is an application's number in ct mark; 0 for none known.
func AppNumber(name string) int {
	if name == AppUnknown {
		return AppUnknownNumber
	}
	if i := slices.Index(Applications, name); i >= 0 {
		return i + 1
	}
	return 0
}

// AppName is the application of a number, "" for 0 or one unknown here.
func AppName(n int) string {
	if n == AppUnknownNumber {
		return AppUnknown
	}
	if n >= 1 && n <= len(Applications) {
		return Applications[n-1]
	}
	return ""
}

// What a rule with Applications does with a connection Suricata could
// not identify (Rule.OnUnknown; "" is drop).
const (
	OnUnknownDrop   = "drop"
	OnUnknownAccept = "accept"
)

// MaxRuleID is the highest rule id: ct mark keeps the id in its low 24
// bits, the application in the top 8.
const MaxRuleID = 1<<24 - 1

// AppAllowed lists the application numbers r accepts: its applications,
// and unknown with OnUnknown accept.
func (r Rule) AppAllowed() []int {
	var out []int
	for _, a := range r.Applications {
		out = append(out, AppNumber(a))
	}
	if r.OnUnknown == OnUnknownAccept {
		out = append(out, AppUnknownNumber)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// HasApps says whether the instance has a rule with Applications: it then
// runs Suricata for application matching.
func (in *Instance) HasApps() bool {
	return len(in.AppRules()) > 0
}

// AppRules are the rules with Applications (input and forward accept
// rules with an id, as validated).
func (in *Instance) AppRules() []Rule {
	var out []Rule
	for _, r := range in.Rules {
		if r.Kind != RuleKindComment && r.ID != 0 && len(r.Applications) > 0 {
			out = append(out, r)
		}
	}
	return out
}

// AppsInUse are the applications the instance's rules name (but unknown),
// in Applications' order.
func (in *Instance) AppsInUse() []string {
	used := map[string]bool{}
	for _, r := range in.Rules {
		if r.Kind == RuleKindComment || r.ID == 0 {
			continue
		}
		for _, a := range r.Applications {
			used[a] = true
		}
	}
	var out []string
	for _, a := range Applications {
		if used[a] {
			out = append(out, a)
		}
	}
	return out
}

// ruleApps checks a rule's applications: an input or forward accept rule
// with an id, TCP or UDP services alone, no SYN proxy (D3).
func (v *validator) ruleApps(rp string, r Rule) {
	if len(r.Applications) == 0 {
		if r.OnUnknown != "" {
			v.addf("%s: \"if not identified\" is for a rule with applications", rp)
		}
		return
	}
	if r.Action != ActionAccept || r.ID == 0 || (r.Chain != ChainInput && r.Chain != ChainForward) {
		v.addf("%s: applications are for input and forward accept rules", rp)
	}
	seen := map[string]bool{}
	for _, a := range r.Applications {
		if AppNumber(a) == 0 {
			v.addf("%s: unknown application %q", rp, a)
		}
		if seen[a] {
			v.addf("%s: application %q twice", rp, a)
		}
		seen[a] = true
	}
	switch r.OnUnknown {
	case "", OnUnknownDrop, OnUnknownAccept:
	default:
		v.addf("%s: invalid \"if not identified\" %q", rp, r.OnUnknown)
	}
	for _, s := range r.Services {
		if s.Protocol != ProtoTCP && s.Protocol != ProtoUDP {
			v.addf("%s: a rule with applications matches TCP and UDP services alone", rp)
			break
		}
	}
	if r.SynProxy != nil {
		v.addf("%s: a rule with applications can't have a SYN proxy", rp)
	}
}
