// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import (
	"net/netip"
	"net/url"
)

// IDS is the instance's intrusion detection: Suricata in its namespace,
// inspecting the connections of the accept rules with IDS set, of which the
// ruleset sends it a copy of every packet (NFLOG group IDSLogGroup; it never
// decides what passes), and reporting the matches of the firewall's ruleset
// (Document.IDSRuleset) as alerts. See dev/design-app-id.md, phase 1.
type IDS struct {
	// HomeNet is Suricata's HOME_NET, the networks the rules protect;
	// empty: the prefixes of the instance's interfaces.
	HomeNet []string `json:"home_net,omitempty"`
}

// IDSRuleset is where the agent downloads the rules every instance's IDS
// uses: a .tar.gz of .rules files (Emerging Threats' layout) or one
// .rules file. It is downloaded when it never was or its URL changed, and
// again by a task of kind TaskIDSRuleset. The builder sets it when an
// instance has an IDS.
type IDSRuleset struct {
	URL string `json:"url"`
}

// DefaultIDSRulesetURL is Emerging Threats' open ruleset for Suricata 7.
const DefaultIDSRulesetURL = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"

// CheckIDSRulesetURL checks a ruleset URL: http or https, with a host.
func CheckIDSRulesetURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || len(s) > 1024 {
		return "the ruleset URL must be an http or https URL"
	}
	return ""
}

func (v *validator) idsRuleset(r *IDSRuleset) {
	if r == nil {
		return
	}
	if e := CheckIDSRulesetURL(r.URL); e != "" {
		v.addf("ids: %s", e)
	}
}

func (v *validator) ids(p string, s *IDS) {
	for _, a := range s.HomeNet {
		if _, err := netip.ParsePrefix(a); err != nil {
			v.addf("%s: ids: invalid home network %q", p, a)
		}
	}
}

// ruleIDS checks a rule's IDS: an accept rule of input or forward with an
// id (its connections are found by it, ct mark), in an instance with an
// IDS.
func (v *validator) ruleIDS(rp string, in *Instance, r Rule) {
	if r.Action != ActionAccept || r.ID == 0 || (r.Chain != ChainInput && r.Chain != ChainForward) {
		v.addf("%s: IDS inspection is for input and forward accept rules", rp)
	}
	if in.IDS == nil {
		v.addf("%s: IDS inspection, but the virtual firewall's IDS is off", rp)
	}
}

// IDSRules are the ids of the rules whose connections the IDS inspects.
func (in *Instance) IDSRules() []uint32 {
	if in.IDS == nil {
		return nil
	}
	var ids []uint32
	for _, r := range in.Rules {
		if r.IDS && r.Kind != RuleKindComment && r.Action == ActionAccept && r.ID != 0 {
			ids = append(ids, r.ID)
		}
	}
	return ids
}
