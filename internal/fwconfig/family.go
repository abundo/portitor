// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

// FamilyMatch is a rule's match for one IP version: Family is ipv4 or
// ipv6, and Src/Dst hold only addresses of that version, and IP list
// references (which render as that version's set). Family is the
// rule's own (possibly empty) family when the rule has no addresses.
type FamilyMatch struct {
	Family   string
	Src, Dst []string
}

// MatchFamilies splits a match into one FamilyMatch per IP version it can
// apply to (see Rule). A rule without addresses stays a single match. An
// empty result means the addresses, family and protocol exclude each other.
// Unparseable addresses are ignored; Validate reports them.
func MatchFamilies(family, proto string, src, dst []string) []FamilyMatch {
	if len(src) == 0 && len(dst) == 0 {
		return []FamilyMatch{{Family: family}}
	}
	var out []FamilyMatch
	for _, fam := range []string{"ipv4", "ipv6"} {
		if family != "" && family != fam {
			continue
		}
		if (proto == "icmp" && fam != "ipv4") || (proto == "icmpv6" && fam != "ipv6") {
			continue
		}
		s, d := filterFamily(src, fam), filterFamily(dst, fam)
		if (len(src) > 0 && len(s) == 0) || (len(dst) > 0 && len(d) == 0) {
			continue
		}
		out = append(out, FamilyMatch{Family: fam, Src: s, Dst: d})
	}
	return out
}

// filterFamily keeps the entries of one IP version. IP list and address
// set references stay in both: a list may hold either (the renderer leaves
// out an address set's empty version).
func filterFamily(list []string, fam string) []string {
	var out []string
	for _, a := range list {
		if _, ok := IPListName(a); ok || IsVPNRef(a) {
			out = append(out, a)
		} else if _, ok := AddressSetName(a); ok {
			out = append(out, a)
		} else if p, err := ParseAddrOrPrefix(a); err == nil && p.Addr().Is4() == (fam == "ipv4") {
			out = append(out, a)
		}
	}
	return out
}

// AddrFamily is "ipv4" or "ipv6" for an address or prefix, "" if invalid.
func AddrFamily(s string) string {
	p, err := ParseAddrOrPrefix(s)
	switch {
	case err != nil:
		return ""
	case p.Addr().Is4():
		return "ipv4"
	}
	return "ipv6"
}

// RuleMatch is one nft rule's worth of a Rule: one service match for one
// IP version (see MatchFamilies).
type RuleMatch struct {
	FamilyMatch
	Service ServiceMatch
}

// Matches splits a rule into one RuleMatch per service match and IP version
// it applies to. A rule without services has one match of any protocol
// (an empty Service). A service of the other IP version than the rule's
// family (icmp in an ipv6 rule) is left out; an empty result means nothing
// is left, which Validate reports.
func (r Rule) Matches() []RuleMatch {
	services := r.Services
	if len(services) == 0 {
		services = []ServiceMatch{{}}
	}
	var out []RuleMatch
	for _, s := range services {
		if (r.Family == "ipv4" && s.Protocol == ProtoICMPv6) || (r.Family == "ipv6" && s.Protocol == ProtoICMP) {
			continue
		}
		for _, m := range MatchFamilies(r.Family, s.Protocol, r.SrcAddrs, r.DstAddrs) {
			out = append(out, RuleMatch{FamilyMatch: m, Service: s})
		}
	}
	return out
}
