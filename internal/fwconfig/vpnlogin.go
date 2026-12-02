// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import (
	"slices"

	"github.com/abundo/portitor/internal/totp"
)

// VPNLogin is who may log in to a VPN server with a user name and password
// (OpenVPN, IPsec remote access), checked by the agent as portitor-config
// checks a GUI login: a local user's password against its hash, a
// directory user's (and a user the firewall doesn't have yet) at the
// document's Directory. Each VPN server has its own, as each has its own
// required role.
type VPNLogin struct {
	// Users are the firewall's users. A user it doesn't have may log in
	// through the Directory, and is then copied to the users.
	Users []VPNUser `json:"users,omitempty"`
	// RequireRole limits the logins to a role's members: the users not
	// Denied, and the directory users in a group mapped to the role
	// (RoleGroups, DNs).
	RequireRole bool     `json:"require_role,omitempty"`
	RoleGroups  []string `json:"role_groups,omitempty"`
	// TwoFactor asks for a TOTP code with the password: "" not,
	// VPNTwoFactorUser of the users with two-factor login on (their TOTP),
	// VPNTwoFactorRequired of everyone, refusing a user without it.
	TwoFactor string `json:"two_factor,omitempty"`
}

// VPNUser is one of the firewall's users: a local one with the bcrypt
// hash of their password, or a directory user (LDAP), whose password the
// Directory checks. Denied is a user outside the required role, who has
// no hash (a directory user may still be let in by RoleGroups). TOTP is
// the secret of a user with two-factor login on, with TwoFactor only.
type VPNUser struct {
	Name   string `json:"name"`
	Hash   string `json:"hash,omitempty" secret:"true"`
	LDAP   bool   `json:"ldap,omitempty"`
	Denied bool   `json:"denied,omitempty"`
	TOTP   string `json:"totp,omitempty" secret:"true"`
}

// Values of VPNLogin.TwoFactor.
const (
	VPNTwoFactorOff      = ""
	VPNTwoFactorUser     = "user"
	VPNTwoFactorRequired = "required"
)

// VPNTwoFactors are the values of VPNLogin.TwoFactor.
var VPNTwoFactors = []string{VPNTwoFactorOff, VPNTwoFactorUser, VPNTwoFactorRequired}

// ValidVPNUser checks a name to log in with.
func ValidVPNUser(s string) bool { return vpnUserRe.MatchString(s) }

// User is the user called name, or nil.
func (l *VPNLogin) User(name string) *VPNUser {
	i := slices.IndexFunc(l.Users, func(u VPNUser) bool { return u.Name == name })
	if i < 0 {
		return nil
	}
	return &l.Users[i]
}

func (v *validator) vpnLogin(p string, l VPNLogin) {
	if !slices.Contains(VPNTwoFactors, l.TwoFactor) {
		v.addf("%s: two-factor must be one of %q", p, VPNTwoFactors)
	}
	users := map[string]bool{}
	for _, u := range l.Users {
		if !ValidVPNUser(u.Name) {
			v.addf("%s: invalid user name %q", p, u.Name)
		}
		local := !u.LDAP && !u.Denied
		if (local && !bcryptRe.MatchString(u.Hash)) || (!local && u.Hash != "") {
			v.addf("%s: user %q: invalid password hash", p, u.Name)
		}
		if u.TOTP != "" && (l.TwoFactor == VPNTwoFactorOff || u.Denied || !totp.ValidSecret(u.TOTP)) {
			v.addf("%s: user %q: invalid TOTP secret", p, u.Name)
		}
		if users[u.Name] {
			v.addf("%s: duplicate user %q", p, u.Name)
		}
		users[u.Name] = true
	}
	for _, g := range l.RoleGroups {
		if g == "" || !checkLDAPText(g) {
			v.addf("%s: invalid role group %q", p, g)
		}
	}
}
