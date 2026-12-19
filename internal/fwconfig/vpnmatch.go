// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import (
	"regexp"
	"slices"
	"strings"
)

// A filter rule's address may name a VPN user ("user:alice") or a role
// ("role:sales"): it matches the addresses the user's, or every member's,
// OpenVPN and IPsec remote access sessions have while they are logged in.
// The ruleset declares a set per reference and IP version; the agent fills
// it from the live sessions.
const (
	UserRef = "user:"
	RoleRef = "role:"
)

// VPNRef returns the kind ("user" or "role") and name an address entry
// refers to, if it is a VPN user or role reference.
func VPNRef(entry string) (kind, name string, ok bool) {
	if n, ok := strings.CutPrefix(entry, UserRef); ok {
		return "user", n, true
	}
	if n, ok := strings.CutPrefix(entry, RoleRef); ok {
		return "role", n, true
	}
	return "", "", false
}

// IsVPNRef reports whether an address entry is a VPN user or role
// reference.
func IsVPNRef(entry string) bool {
	_, _, ok := VPNRef(entry)
	return ok
}

// VPNRole is a role a rule names, with what makes a VPN session one of
// its members: its users by name, and the directory groups mapped to it
// (a directory user's groups at their login).
type VPNRole struct {
	Name    string   `json:"name"`
	Members []string `json:"members,omitempty"`
	Groups  []string `json:"groups,omitempty"`
}

// VPNRole returns the named role, or nil.
func (d *Document) VPNRole(name string) *VPNRole {
	i := slices.IndexFunc(d.VPNRoles, func(r VPNRole) bool { return r.Name == name })
	if i < 0 {
		return nil
	}
	return &d.VPNRoles[i]
}

// UsedVPNRefs returns the VPN user and role references of the instance's
// rules and policy routes, in order of first use.
func (in *Instance) UsedVPNRefs() []string {
	var out []string
	add := func(list []string) {
		for _, a := range list {
			if IsVPNRef(a) && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	for _, r := range in.Rules {
		add(r.SrcAddrs)
		add(r.DstAddrs)
	}
	for _, r := range in.PolicyRoutes {
		add(r.SrcAddrs)
		add(r.DstAddrs)
	}
	return out
}

// vpnRoleNameRe is a role's name as it may reach the agent.
var vpnRoleNameRe = regexp.MustCompile(`^[A-Za-z0-9._@ -]{1,64}$`)

func (v *validator) vpnRoles(roles []VPNRole) {
	seen := map[string]bool{}
	for _, r := range roles {
		if !vpnRoleNameRe.MatchString(r.Name) {
			v.addf("vpn role %q: invalid name", r.Name)
			continue
		}
		if seen[r.Name] {
			v.addf("vpn role %q: duplicate", r.Name)
		}
		seen[r.Name] = true
		v.roles[r.Name] = true
		for _, m := range r.Members {
			if !ValidVPNUser(m) {
				v.addf("vpn role %s: invalid member %q", r.Name, m)
			}
		}
		for _, g := range r.Groups {
			if g == "" || !checkLDAPText(g) {
				v.addf("vpn role %s: invalid group %q", r.Name, g)
			}
		}
	}
}

// vpnRef checks a VPN reference in a match's addresses.
func (v *validator) vpnRef(p, a string, lists bool) bool {
	kind, name, _ := VPNRef(a)
	switch {
	case !lists:
		v.addf("%s: %s: only filter rules can match VPN users", p, a)
	case kind == "user" && !ValidVPNUser(name):
		v.addf("%s: invalid VPN user %q", p, name)
	case kind == "role" && !v.roles[name]:
		v.addf("%s: unknown role %q", p, name)
	default:
		return true
	}
	return false
}
