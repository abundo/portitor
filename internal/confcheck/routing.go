// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/fwconfig"
)

// VRFs and the routing protocols. Their objects (prefix lists, route maps,
// BGP, OSPF, IS-IS) are checked as a whole by fwconfig.Validate when the
// document is built (fwconfig.Check*): a save's warnings, a commit's
// errors. Here: what the GUI normalized, and what refers across rows.

func init() {
	register("/virtual-firewall/routing/vrf", hook{check: checkVRF})

	// The main table's blocks (routing bgp, ospf, ospf3, isis) are
	// containers, checked with their virtual firewall (routingBlocks);
	// their VRFs' are entries.
	register("/virtual-firewall/routing/bgp/vrf", hook{normalize: normalizeBGP, check: checkBGP})
	for _, at := range []string{"/virtual-firewall/routing/bgp", "/virtual-firewall/routing/bgp/vrf"} {
		register(at+"/neighbor", hook{normalize: normalizeNeighbor, check: checkNeighbor})
		register(at+"/peer-group", hook{normalize: normalizePeer})
	}
}

// protocols are the routing protocols' blocks: the main table's
// containers, each with a vrf list of the VRFs' blocks.
var protocols = []string{"bgp", "ospf", "ospf3", "isis"}

// blockOf is the routing block e is in (or is): a protocol's container
// below routing, or a VRF's entry of it; nil for none.
func blockOf(e *datastore.Node) *datastore.Node {
	for n := e; n != nil && n.Parent != nil; n = n.Parent {
		if n.S.Parent != nil && n.S.Parent.Name == "routing" && slices.Contains(append(slices.Clone(protocols), "static"), n.S.Name) && !n.IsEntry() {
			return n
		}
		if n.IsEntry() && n.S.Name == "vrf" && n.S.Parent != nil && slices.Contains(append(slices.Clone(protocols), "static"), n.S.Parent.Name) {
			return n
		}
	}
	return nil
}

// vrfOf is a routing entry's VRF by where it is (a protocol's vrf <name>
// block), "" for the main table.
func vrfOf(e *datastore.Node) string {
	if b := blockOf(e); b != nil && b.IsEntry() {
		return b.Leaf("name")
	}
	return ""
}

// protocolOf is the protocol of the routing block e is in: bgp, ospf,
// ospf3, isis or static; "" for none.
func protocolOf(e *datastore.Node) string {
	b := blockOf(e)
	if b == nil {
		return ""
	}
	if b.IsEntry() {
		return b.S.Parent.Name
	}
	return b.S.Name
}

// ospfVersion is the OSPF version of an entry of ospf (2) or ospf3 (3).
func ospfVersion(e *datastore.Node) int {
	if protocolOf(e) == "ospf3" {
		return 3
	}
	return 2
}

// routingBlocks normalizes and checks the main table's blocks of in
// (containers, whose changes are in's).
func routingBlocks(c *Ctx, in *datastore.Node, check bool) []error {
	var errs []error
	if b := in.NodeAt("routing/bgp"); b != nil {
		if !check {
			_ = normalizeBGP(c, b)
		} else {
			errs = append(errs, checkBGP(c, b)...)
		}
	}
	for _, o := range []string{"routing/ospf", "routing/ospf3"} {
		b := in.NodeAt(o)
		switch {
		case b == nil:
		case check:
			errs = append(errs, checkOSPF(c, b)...)
		default:
			if err := normalizeOSPF(c, b); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if b := in.NodeAt("routing/isis"); b != nil {
		if !check {
			if err := normalizeISIS(c, b); err != nil {
				errs = append(errs, err)
			}
		} else {
			errs = append(errs, checkISISConfig(c, b)...)
		}
	}
	return errs
}

// checkInVRF: an interface named by a VRF's block's entry (OSPF, IS-IS)
// is in that VRF, and one of the main table's in none.
func checkInVRF(e *datastore.Node, leaf string) []error {
	ifname := e.Leaf(leaf)
	ifc := instanceOf(e).Entry("interface", []string{ifname})
	if ifc == nil {
		return nil
	}
	if v := vrfOf(e); ifc.Leaf("vrf") != v {
		return []error{fail("%s: %s is in %s; it belongs in %s's block", leaf, ifname, vrfText(ifc.Leaf("vrf")), vrfText(ifc.Leaf("vrf")))}
	}
	return nil
}

func vrfText(v string) string {
	if v == "" {
		return "the main table"
	}
	return "VRF " + v
}

func checkVRF(c *Ctx, v *datastore.Node) []error {
	var errs []error
	in, name := instanceOf(v), v.Leaf("name")
	if name == "lo" || strings.HasPrefix(name, fwconfig.IFBPrefix) || strings.HasPrefix(name, fwconfig.NAT64DevicePrefix) ||
		strings.HasPrefix(name, "vrrp4-") || strings.HasPrefix(name, "vrrp6-") || fwconfig.IsL3VNIName(name) {
		errs = append(errs, fail("name: that prefix is for the firewall's own devices"))
	}
	if ifaceNames(c, in)[name] {
		errs = append(errs, fail("name: %s is an interface of this virtual firewall", name))
	}
	if in.Entry("interface-zone", []string{name}) != nil {
		errs = append(errs, fail("name: an interface zone is named %s", name))
	}
	if msg := fwconfig.CheckVRFTable(num(v, "route-table")); msg != "" {
		errs = append(errs, fail("route-table: %s", msg))
	}
	for _, o := range in.ListAt("routing/vrf") {
		if o != v && o.Leaf("route-table") == v.Leaf("route-table") {
			errs = append(errs, fail("route-table: %s is VRF %s's", v.Leaf("route-table"), o.Leaf("name")))
		}
	}
	return errs
}

// words writes a list of words with one space between them.
func words(e *datastore.Node, leaves ...string) {
	for _, l := range leaves {
		if v, ok := e.Leaves[l]; ok {
			e.Leaves[l] = strings.Join(strings.Fields(v), " ")
		}
	}
}

func normalizeCommunityList(c *Ctx, l *datastore.Node) error {
	if k := l.Leaf("kind"); k == fwconfig.CommunityStandard || k == fwconfig.CommunityLargeStandard {
		for _, e := range l.Lists["entry"] {
			words(e, "value")
		}
	}
	return nil
}

func normalizeRouteMap(c *Ctx, m *datastore.Node) error {
	for _, e := range m.Lists["entry"] {
		words(e, "set-as-path-prepend", "set-community", "set-large-community")
		if e.Leaf("action") == fwconfig.Deny {
			// A deny sets nothing: it keeps its matches.
			for name := range e.Leaves {
				if strings.HasPrefix(name, "set-") || name == "on-match-next" {
					delete(e.Leaves, name)
				}
			}
		}
	}
	return nil
}

func normalizeBGP(c *Ctx, b *datastore.Node) error {
	for _, r := range []string{"connected-v4", "static-v4", "connected-v6", "static-v6", "ospf-v4", "ospf-v6", "isis-v4", "isis-v6"} {
		if !on(b, "redist-"+r) {
			clear(b, "redist-"+r+"-map")
		}
	}
	return nil
}

func checkBGP(c *Ctx, b *datastore.Node) []error {
	var errs []error
	if on(b, "evpn") && vrfOf(b) != "" {
		errs = append(errs, fail("evpn: EVPN is for the main table's BGP only"))
	}
	if on(b, "enabled") && num(b, "autonomous-system") == 0 {
		errs = append(errs, fail("autonomous-system: the local AS is missing (1-4294967295)"))
	}
	return errs
}

func normalizeNeighbor(c *Ctx, n *datastore.Node) error {
	if a, err := netip.ParseAddr(n.Leaf("address")); err == nil && !a.IsLinkLocalUnicast() {
		clear(n, "interface") // only a link-local neighbour has one
	}
	return normalizePeer(c, n)
}

// normalizePeer drops the filters of a family not activated.
func normalizePeer(c *Ctx, n *datastore.Node) error {
	for _, f := range []string{"v4", "v6"} {
		if !on(n, f+"-activate") {
			clear(n, f+"-prefix-list-in", f+"-prefix-list-out", f+"-route-map-in", f+"-route-map-out")
		}
	}
	return nil
}

func checkNeighbor(c *Ctx, n *datastore.Node) []error {
	var errs []error
	in, vrf := instanceOf(n), vrfOf(n)
	var group *datastore.Node
	if g := n.Leaf("peer-group"); g != "" {
		if group = n.Parent.Entry("peer-group", []string{g}); group != nil && vrfOf(group) != vrf {
			errs = append(errs, fail("peer-group: %s is %s's, not %s's", g, vrfText(vrfOf(group)), vrfText(vrf)))
		}
	}
	for _, l := range []string{"interface", "update-source"} {
		if i := n.Leaf(l); i != "" {
			if ifc := in.Entry("interface", []string{i}); ifc != nil && ifc.Leaf("vrf") != vrf {
				errs = append(errs, fail("%s: %s is in %s, the neighbour in %s", l, i, vrfText(ifc.Leaf("vrf")), vrfText(vrf)))
			}
		}
	}
	if n.Leaf("peer-as") == "" && (group == nil || group.Leaf("peer-as") == "") {
		errs = append(errs, fail("peer-as: missing, on the neighbour or its peer group"))
	}
	return errs
}

func init() {
	register("/virtual-firewall/routing/isis/vrf", hook{normalize: normalizeISIS, check: checkISISConfig})
}

// normalizeISIS keeps the NET in lower case, or makes it from an
// interface's IPv4 address (the builder makes it again on deploy, so it
// follows the address).
func normalizeISIS(c *Ctx, s *datastore.Node) error {
	if n, ok := s.Leaves["net"]; ok {
		if net, ok := fwconfig.ParseISISNet(n); ok {
			s.Leaves["net"] = net
		}
	}
	ifname := s.Leaf("net-interface")
	if ifname == "" {
		clear(s, "net-area")
		return nil
	}
	area, ok := fwconfig.ParseISISArea(s.Leaf("net-area"))
	if !ok {
		return fail("net-area: %q must be an AFI byte and up to 12 more bytes in groups of two (49.0001)", s.Leaf("net-area"))
	}
	set(s, "net-area", area)
	ifc := instanceOf(s).Entry("interface", []string{ifname})
	if ifc == nil {
		return fail("net-interface: %q is not an interface of this virtual firewall", ifname)
	}
	if ifc.Leaf("vrf") != vrfOf(s) {
		return fail("net-interface: %s is in %s, IS-IS in %s", ifname, vrfText(ifc.Leaf("vrf")), vrfText(vrfOf(s)))
	}
	net, ok := fwconfig.ISISNetFromAddresses(area, ifc.LeafLists["addresses"])
	if !ok {
		return fail("net-interface: %s has no static IPv4 address to make the NET from", ifname)
	}
	set(s, "net", net)
	return nil
}
