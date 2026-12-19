// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/ldapauth"
	"github.com/abundo/portitor/internal/render"
)

// Rules that match VPN users and roles ("user:alice", "role:sales",
// fwconfig.VPNRef) match a set per reference, which the ruleset fills by
// including the reference's elements file (render.Paths.VPNSetFile). The
// agent writes those files from the live OpenVPN and IPsec remote access
// sessions and reloads the sets that changed: at once when an OpenVPN
// client connects or disconnects, and every vpnSetPoll (IPsec, and a
// safety net).

const vpnSetPoll = 5 * time.Second

// vpnSession is one logged-in VPN client: who, and its tunnel addresses.
type vpnSession struct {
	User  string
	Addrs []netip.Addr
}

// vpnSets keeps what the elements files hold, by reference.
type vpnSets struct {
	mu sync.Mutex
	// want is the last computed contents of each reference's file.
	want map[string]string
	// sessions lists the live sessions (Agent.vpnSessions; a fake in
	// tests).
	sessions func(context.Context) ([]vpnSession, bool)
	// addrs is what each reference's sets hold, to know the addresses
	// that leave them.
	addrs map[string][]netip.Addr
	// dropConns ends the connections from and to addrs in a namespace
	// (dropConnections; a fake in tests).
	dropConns func(netns string, addrs []netip.Addr) error
}

func newVPNSets() *vpnSets {
	return &vpnSets{want: map[string]string{}, addrs: map[string][]netip.Addr{}}
}

// vpnSetAddrs computes the addresses of each reference from the sessions:
// a user's are the sessions of that name; a role's, the sessions of its
// members and of the directory users in one of its groups (groups: each
// user's at their login). Pure.
func vpnSetAddrs(refs []string, roles []fwconfig.VPNRole, sessions []vpnSession, groups map[string][]string) map[string][]netip.Addr {
	out := map[string][]netip.Addr{}
	for _, ref := range refs {
		kind, name, ok := fwconfig.VPNRef(ref)
		if !ok {
			continue
		}
		var role *fwconfig.VPNRole
		if kind == "role" {
			i := slices.IndexFunc(roles, func(r fwconfig.VPNRole) bool { return r.Name == name })
			if i < 0 {
				out[ref] = nil
				continue
			}
			role = &roles[i]
		}
		var addrs []netip.Addr
		for _, s := range sessions {
			match := s.User == name
			if role != nil {
				match = slices.Contains(role.Members, s.User) || ldapauth.InGroups(groups[s.User], role.Groups)
			}
			if !match {
				continue
			}
			for _, a := range s.Addrs {
				if !slices.Contains(addrs, a) {
					addrs = append(addrs, a)
				}
			}
		}
		slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
		out[ref] = addrs
	}
	return out
}

// usedVPNRefs are the references of every instance of doc.
func usedVPNRefs(doc *fwconfig.Document) []string {
	var out []string
	for i := range doc.Instances {
		for _, r := range doc.Instances[i].UsedVPNRefs() {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// prepareVPNSets writes the elements file of every reference of doc before
// a ruleset that includes it is checked or loaded, with what the sessions
// last gave (empty for a new reference), and removes the files of the
// references no longer used. Caller holds a.mu.
func (a *Agent) prepareVPNSets(doc *fwconfig.Document) error {
	refs := usedVPNRefs(doc)
	m := a.vpnSets
	m.mu.Lock()
	defer m.mu.Unlock()
	keep := map[string]bool{}
	for _, ref := range refs {
		path := a.cfg.Paths.VPNSetFile(ref)
		keep[filepath.Base(path)] = true
		content, ok := m.want[ref]
		if !ok {
			content = render.VPNSetElements(ref, nil)
			m.want[ref] = content
		}
		if err := atomicWrite(path, []byte(content), 0o644); err != nil {
			return err
		}
	}
	for ref := range m.want {
		if !slices.Contains(refs, ref) {
			delete(m.want, ref)
			delete(m.addrs, ref)
		}
	}
	dir := filepath.Dir(a.cfg.Paths.VPNSetFile(fwconfig.UserRef + "x"))
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if !keep[e.Name()] {
				os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	return nil
}

// vpnSessions are the clients logged in to the OpenVPN and IPsec remote
// access servers. ok is false when one of them couldn't be asked: its
// sessions are then not known, and the sets are left as they are.
func (a *Agent) vpnSessions(ctx context.Context) (out []vpnSession, ok bool) {
	ok = true
	for _, srv := range a.ovpn.Status(ctx).Servers {
		if srv.Error != "" && srv.Error != "OpenVPN is not running" {
			ok = false
		}
		for _, c := range srv.Clients {
			out = append(out, vpnSession{User: c.User, Addrs: parseAddrs(c.Address, c.Address6)})
		}
	}
	for _, in := range a.IPsec(ctx).Instances {
		if in.Error != "" {
			// charon not answering: its tunnels are down too, unless
			// it is starting; keep the sets until it answers.
			ok = false
		}
		for _, sa := range in.SAs {
			if sa.User != "" && len(sa.VirtualIPs) > 0 {
				out = append(out, vpnSession{User: sa.User, Addrs: parseAddrs(sa.VirtualIPs...)})
			}
		}
	}
	return out, ok
}

// parseAddrs reads tunnel addresses, with or without a prefix length.
func parseAddrs(list ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range list {
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Addr().Unmap())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// syncVPNSets brings the sets up to date with the sessions: each
// reference whose addresses changed gets its file written and its sets
// reloaded in every instance that uses it.
func (a *Agent) syncVPNSets(ctx context.Context) error {
	a.mu.Lock()
	doc := a.applied
	a.mu.Unlock()
	if doc == nil {
		return nil
	}
	refs := usedVPNRefs(doc)
	if len(refs) == 0 {
		return nil
	}
	list := a.vpnSessions
	if f := a.vpnSets.sessions; f != nil {
		list = f
	}
	sessions, ok := list(ctx)
	if !ok {
		return nil
	}
	addrs := vpnSetAddrs(refs, doc.VPNRoles, sessions, a.vpnAuth.groupsOf())

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.applied != doc {
		return nil // an apply came between: the next sync takes it
	}
	m := a.vpnSets
	m.mu.Lock()
	changed := map[string]string{}
	for _, ref := range refs {
		content := render.VPNSetElements(ref, addrs[ref])
		if m.want[ref] != content {
			changed[ref] = content
		}
	}
	m.mu.Unlock()
	if len(changed) == 0 {
		return nil
	}
	defer a.log.Take()
	var errs []error
	// The addresses that left a set, by namespace: their connections end,
	// so a user who logged out (or left the role) keeps none the rule let
	// in.
	gone := map[string][]netip.Addr{}
	for _, ref := range slices.Sorted(maps.Keys(changed)) {
		if err := atomicWrite(a.cfg.Paths.VPNSetFile(ref), []byte(changed[ref]), 0o644); err != nil {
			errs = append(errs, err)
			continue
		}
		failed := false
		for i := range doc.Instances {
			in := &doc.Instances[i]
			if !slices.Contains(in.UsedVPNRefs(), ref) {
				continue
			}
			c := command{Netns: in.NetnsName(), Name: "nft", Args: []string{"-f", "-"}, Stdin: []byte(render.VPNSetReload(ref, a.cfg.Paths))}
			if err := a.do(ctx, c); err != nil {
				errs = append(errs, fmt.Errorf("instance %s: %s: %w", in.Name, ref, err))
				failed = true
			}
		}
		if !failed {
			m.mu.Lock()
			m.want[ref] = changed[ref]
			left := leftAddrs(m.addrs[ref], addrs[ref])
			m.addrs[ref] = addrs[ref]
			m.mu.Unlock()
			for i := range doc.Instances {
				if in := &doc.Instances[i]; len(left) > 0 && slices.Contains(in.UsedVPNRefs(), ref) {
					for _, x := range left {
						if !slices.Contains(gone[in.NetnsName()], x) {
							gone[in.NetnsName()] = append(gone[in.NetnsName()], x)
						}
					}
				}
			}
			slog.Info("vpn sets: updated", "ref", ref, "addresses", len(addrs[ref]))
		}
	}
	drop := m.dropConns
	if drop == nil {
		drop = a.dropConnections
	}
	for _, ns := range slices.Sorted(maps.Keys(gone)) {
		if err := drop(ns, gone[ns]); err != nil {
			errs = append(errs, fmt.Errorf("ending the connections of %v: %w", gone[ns], err))
		} else {
			slog.Info("vpn sets: ended the connections of addresses that left", "netns", ns, "addresses", gone[ns])
		}
	}
	return errors.Join(errs...)
}

// leftAddrs are the addresses of old not in now.
func leftAddrs(old, now []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range old {
		if !slices.Contains(now, a) {
			out = append(out, a)
		}
	}
	return out
}

// dropConnections deletes the conntrack entries from or to addrs in the
// namespace netns ("" the host's), as the connections view's flush does.
func (a *Agent) dropConnections(netns string, addrs []netip.Addr) error {
	if a.cfg.DryRun {
		return nil
	}
	h, err := conntrackHandle(netns)
	if err != nil {
		return err
	}
	defer h.Close()
	var errs []error
	for _, fam := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
		var filters []netlink.CustomConntrackFilter
		for _, x := range addrs {
			if x.Is4() != (fam == unix.AF_INET) {
				continue
			}
			for _, tp := range []netlink.ConntrackFilterType{netlink.ConntrackOrigSrcIP, netlink.ConntrackOrigDstIP} {
				f := &netlink.ConntrackFilter{}
				if err := f.AddIP(tp, x.AsSlice()); err != nil {
					return err
				}
				filters = append(filters, f)
			}
		}
		if len(filters) == 0 {
			continue
		}
		if _, err := h.ConntrackDeleteFilters(netlink.ConntrackTable, fam, filters...); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// vpnSetLoop syncs the sets when a VPN session starts or ends, after an
// apply, and every vpnSetPoll, until ctx is done.
func (a *Agent) vpnSetLoop(ctx context.Context) {
	t := time.NewTicker(vpnSetPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.vpnAuth.changed:
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := a.syncVPNSets(cctx); err != nil {
			slog.Warn("vpn sets", "err", err)
		}
		cancel()
	}
}
