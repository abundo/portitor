// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"net/netip"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/netobj"
)

// IPAM ranges: a named range of addresses inside one of its IPAM's
// prefixes (outside the VRFs, or a VRF's), not overlapping the IPAM's
// other ranges nor, with DHCP, a prefix's own DHCP range. Its name is one
// a filter rule of the instance may use, beside the hosts' and address
// lists', so it is none of theirs and unique in the instance.

func init() {
	register("/virtual-firewall/ipam/range", hook{check: checkIpamRange})
	register("/virtual-firewall/ipam/vrf/range", hook{check: checkIpamRange})
}

// ipamRanges are the ranges of an IPAM (ipamHolder's).
func ipamRanges(holder *datastore.Node) []*datastore.Node {
	if holder == nil {
		return nil
	}
	return holder.Lists["range"]
}

// rangeBounds are a range entry's start and end, ok when both parse.
func rangeBounds(r *datastore.Node) (start, end netip.Addr, ok bool) {
	start, err1 := netip.ParseAddr(r.Leaf("start"))
	end, err2 := netip.ParseAddr(r.Leaf("end"))
	return start, end, err1 == nil && err2 == nil
}

// overlaps reports whether a-b and c-d share an address.
func overlaps(a, b, c, d netip.Addr) bool {
	return a.Compare(d) <= 0 && c.Compare(b) <= 0
}

// rangeNamed is the range of the instance in named name (outside the VRFs
// or in one), or nil.
func rangeNamed(in *datastore.Node, name string) *datastore.Node {
	if r := in.EntryAt("ipam/range", []string{name}); r != nil {
		return r
	}
	for _, v := range in.ListAt("ipam/vrf") {
		if r := v.Entry("range", []string{name}); r != nil {
			return r
		}
	}
	return nil
}

// rangeNameUsed names the instance that has a range named name, "" if none.
func rangeNameUsed(c *Ctx, name string) string {
	for _, in := range instances(c.T) {
		if rangeNamed(in, name) != nil {
			return instName(in)
		}
	}
	return ""
}

func checkIpamRange(c *Ctx, r *datastore.Node) []error {
	var errs []error
	name := r.Leaf("name")
	if !netobj.ValidName(name) {
		errs = append(errs, fail("name: letters, digits, _ . -, starting with a letter, at most 63 characters (not \"default\" or \"any\")"))
	}
	if c.T.Root.EntryAt("objects/host", []string{name}) != nil {
		errs = append(errs, fail("name: a host is named %s", name))
	}
	if c.T.Root.EntryAt("objects/address-list", []string{name}) != nil {
		errs = append(errs, fail("name: an address list is named %s", name))
	}
	if o := rangeNamed(instanceOf(r), name); o != nil && o != r {
		errs = append(errs, fail("name: another range of this virtual firewall is named %s", name))
	}
	start, end, ok := rangeBounds(r)
	if !ok {
		return append(errs, fail("start and end: an address each"))
	}
	if start.Is4() != end.Is4() {
		return append(errs, fail("start and end: of one IP version"))
	}
	if start.Compare(end) > 0 {
		return append(errs, fail("start %s is after end %s", start, end))
	}
	holder := r.Parent
	var in *datastore.Node
	for _, p := range ipamPrefixes(holder) {
		pfx, err := netip.ParsePrefix(p.Leaf("prefix"))
		if err == nil && pfx.Contains(start) && pfx.Contains(end) {
			in = p
			if on(r, "dhcp-enabled") && on(p, "dhcp-enabled") {
				if ps, pe, ok := prefixDHCPRange(p); ok && overlaps(start, end, ps, pe) {
					errs = append(errs, fail("the range overlaps the DHCP range %s-%s of prefix %s", ps, pe, pfx))
				}
			}
		}
	}
	if in == nil {
		errs = append(errs, fail("%s-%s is not inside a prefix of this IPAM; add the prefix first", start, end))
	}
	for _, o := range ipamRanges(holder) {
		if o == r {
			continue
		}
		if os, oe, ok := rangeBounds(o); ok && os.Is4() == start.Is4() && overlaps(start, end, os, oe) {
			errs = append(errs, fail("the range overlaps range %s (%s-%s)", o.Leaf("name"), os, oe))
		}
	}
	return errs
}

// prefixDHCPRange is an IPAM prefix's own DHCP range, ok when it has one.
func prefixDHCPRange(p *datastore.Node) (start, end netip.Addr, ok bool) {
	start, err1 := netip.ParseAddr(p.Leaf("dhcp-range-start"))
	end, err2 := netip.ParseAddr(p.Leaf("dhcp-range-end"))
	return start, end, err1 == nil && err2 == nil
}
