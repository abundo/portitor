// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/fwconfig"
)

// A rule's addresses may name a VPN user or role ("user:alice",
// "role:sales", fwconfig.VPNRef): strings, not leafrefs, as IP lists'
// "@name" are. A rename of the user or role rewrites them; a role a rule
// names can't be deleted (checkVPNRefs). A user need not exist: a
// directory user is copied in only after their first login.

func init() {
	register("/aaa/user", hook{normalize: func(c *Ctx, u *datastore.Node) error {
		renameVPNRefs(c, u, fwconfig.UserRef, "username")
		return nil
	}})
	register("/aaa/role", hook{normalize: func(c *Ctx, r *datastore.Node) error {
		renameVPNRefs(c, r, fwconfig.RoleRef, "name")
		return nil
	}})
}

// renameVPNRefs rewrites the rules' and policy routes' references to a
// renamed user or role.
func renameVPNRefs(c *Ctx, e *datastore.Node, prefix, key string) {
	old := c.old(e)
	if old == nil || old.Leaf(key) == e.Leaf(key) {
		return
	}
	from, to := prefix+old.Leaf(key), prefix+e.Leaf(key)
	for _, in := range instances(c.T) {
		for _, list := range []string{"firewall/rules/rule", "routing/policy-route"} {
			for _, r := range in.ListAt(list) {
				for _, leaf := range []string{"src-addrs", "dst-addrs"} {
					for i, v := range r.LeafLists[leaf] {
						if v == from {
							r.LeafLists[leaf][i] = to
						}
					}
				}
			}
		}
	}
}

// checkVPNRefs refuses a role:name of no role.
func checkVPNRefs(c *Ctx, e *datastore.Node, leaves ...string) []error {
	var errs []error
	for _, l := range leaves {
		for _, v := range e.LeafLists[l] {
			if kind, name, ok := fwconfig.VPNRef(v); ok && kind == "role" && c.T.Root.EntryAt("aaa/role", []string{name}) == nil {
				errs = append(errs, fail("%s: no role %s", l, name))
			}
		}
	}
	return errs
}
