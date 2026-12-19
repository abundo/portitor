// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/wgkeys"
	"github.com/abundo/portitor/models"
)

// The virtual firewalls, their interfaces and links, routes and static
// neighbours: the checks of web/resources.go's prepare functions that the
// schema doesn't make.

func init() {
	register("/virtual-firewall", hook{normalize: normalizeInstance, check: checkInstance})
	register("/virtual-firewall/interface", hook{normalize: normalizeInterface, check: checkInterface})
	register("/virtual-firewall/vpn/wireguard/peer", hook{normalize: normalizeWgPeer, check: checkWgPeer})
	// A VPN's settings are its interface's: checked as the interface.
	for _, l := range []string{"wireguard", "openvpn"} {
		register("/virtual-firewall/vpn/"+l, hook{
			normalize: func(c *Ctx, e *datastore.Node) error {
				if i := vpnInterface(e); i != nil {
					return normalizeInterface(c, i)
				}
				return nil
			},
			check: func(c *Ctx, e *datastore.Node) []error {
				i := vpnInterface(e)
				if i == nil || i.Leaf("type") != e.S.Name {
					return []error{fail("interface: %s is no interface of type %s", e.Leaf("interface"), e.S.Name)}
				}
				return checkInterface(c, i)
			},
		})
	}
	register("/virtual-firewall/interface-zone", hook{check: checkInterfaceZone})
	register("/virtual-firewall/static-neighbour", hook{check: checkStaticNeighbour})
	for _, at := range []string{"/virtual-firewall/routing/static/route", "/virtual-firewall/routing/static/vrf/route"} {
		register(at, hook{check: func(c *Ctx, r *datastore.Node) []error {
			if len(r.Lists["next-hop"]) == 0 && len(r.Lists["interface"]) == 0 {
				return []error{fail("a route needs a next hop (a gateway) or an interface")}
			}
			return nil
		}})
		register(at+"/next-hop", hook{check: checkRoute})
		register(at+"/interface", hook{check: checkRoute})
	}
	register("/virtual-firewall/routing/policy-route", hook{check: checkPolicyRoute})
	register("/link", hook{normalize: normalizeLink, check: checkLink})
}

// set sets a leaf of e that the schema knows to take v.
// set sets a leaf of e, by its path below e ("dns-server/upstream").
func set(e *datastore.Node, leaf, v string) {
	if i := strings.LastIndexByte(leaf, '/'); i >= 0 {
		e, leaf = e.EnsureAt(leaf[:i]), leaf[i+1:]
	}
	e.Leaves[leaf] = v
}

// clear deletes leaves of e.
func clear(e *datastore.Node, leaves ...string) {
	for _, l := range leaves {
		d := e
		if i := strings.LastIndexByte(l, '/'); i >= 0 {
			if d, l = e.NodeAt(l[:i]), l[i+1:]; d == nil {
				continue
			}
		}
		delete(d.Leaves, l)
		delete(d.LeafLists, l)
	}
}

// on reports whether the boolean leaf (a path below e) is true.
func on(e *datastore.Node, leaf string) bool { return e.LeafAt(leaf) == "true" }

func num(e *datastore.Node, leaf string) int {
	n, _ := strconv.Atoi(e.LeafAt(leaf))
	return n
}

// normalizeInstance is a virtual firewall's, and the host's (the top
// level, in).
func normalizeInstance(c *Ctx, in *datastore.Node) error {
	// New: a virtual firewall made, or the host given its name (a new
	// installation's first firewall).
	isNew := c.old(in) == nil
	if isHost(in) {
		was := ""
		if old := c.old(in); old != nil {
			was = old.Leaf("hostname")
		}
		// The agent names the host's DHCP server, its leases and DUID, and
		// its state after it, and links name it by it.
		if was != "" && in.Leaf("hostname") != was {
			return fail("hostname: the host keeps its name (%s)", was)
		}
		isNew = in.Leaf("hostname") != "" && was == ""
	}
	if isNew {
		if _, ok := in.HasLeafAt("dns-server/upstream"); !ok {
			set(in, "dns-server/upstream", fwconfig.UpstreamRoot)
		}
		if err := seedInstance(c, in); err != nil {
			return err
		}
	}
	if err := ensureServiceRateLimits(c, in, c.old(in)); err != nil {
		return err
	}
	normalizeInstanceServices(c, in)
	// An interface deleted that was only a zone's member leaves the zone.
	if old := c.old(in); old != nil {
		for _, o := range old.Lists["interface"] {
			if name := o.Leaf("name"); in.Entry("interface", []string{name}) == nil {
				for _, z := range in.Lists["interface-zone"] {
					if ms := z.LeafLists["interfaces"]; slices.Contains(ms, name) {
						z.LeafLists["interfaces"] = slices.DeleteFunc(ms, func(m string) bool { return m == name })
					}
				}
			}
		}
	}
	if ts := in.LeafListAt("dns-server/query-log/types"); ts != nil {
		for i, t := range ts {
			ts[i] = strings.ToUpper(t)
		}
		in.EnsureAt("dns-server/query-log").LeafLists["types"] = dedupe(ts)
	}
	if errs := routingBlocks(c, in, false); len(errs) > 0 {
		return errs[0]
	}
	// An interface deleted takes its VPN settings along.
	for _, l := range []string{fwconfig.KindWireGuard, fwconfig.KindOpenVPN, fwconfig.KindIPsec} {
		if v := in.NodeAt("vpn"); v != nil {
			v.Lists[l] = slices.DeleteFunc(v.Lists[l], func(e *datastore.Node) bool {
				i := in.Entry("interface", []string{e.Leaf("interface")})
				return i == nil || i.Leaf("type") != l
			})
		}
	}
	// A VRF deleted takes its IPAM along.
	if ip := in.NodeAt("ipam"); ip != nil {
		ip.Lists["vrf"] = slices.DeleteFunc(ip.Lists["vrf"], func(v *datastore.Node) bool {
			return in.EntryAt("routing/vrf", []string{v.Leaf("name")}) == nil
		})
		if len(ip.Lists["vrf"]) == 0 {
			delete(ip.Lists, "vrf")
		}
	}
	return nil
}

// checkInstance is a virtual firewall's, and the host's (the top level).
func checkInstance(c *Ctx, in *datastore.Node) []error {
	var errs []error
	name := instName(in)
	switch {
	case isHost(in):
		if name != "" && !fwconfig.ValidDefaultInstanceName(name) {
			errs = append(errs, fail("hostname: letters, digits, '-', '_' and '.', starting with a letter or digit, at most 63 characters"))
		}
	case !fwconfig.ValidInstanceName(name):
		errs = append(errs, fail("name: lowercase letters and digits, starting with a letter, at most 12 characters"))
	case name == c.T.Root.Leaf("hostname"):
		errs = append(errs, fail("name: the host is named %s", name))
	}
	errs = append(errs, routingBlocks(c, in, true)...)
	for _, s := range in.LeafListAt("log/auto") {
		if !fwconfig.ValidAutoService(s) {
			errs = append(errs, fail("log auto: no automatic rule %q", s))
		}
	}
	if p := in.LeafAt("firewall/nat64/prefix"); p != "" {
		if err := fwconfig.CheckNAT64Prefix(p); err != nil {
			errs = append(errs, fail("firewall nat64 prefix: %v", err))
		}
	}
	for _, s := range in.LeafListAt("firewall/nat64/pool4") {
		if !netip.MustParsePrefix(s).Addr().Is4() {
			errs = append(errs, fail("nat64-pool4: %s is not an IPv4 prefix", s))
		}
	}
	if on(in, "ntp/enabled") && len(in.ListAt("ntp/server")) == 0 {
		errs = append(errs, fail("ntp-server: enter at least one server"))
	}
	for _, t := range in.LeafListAt("dns-server/query-log/types") {
		if !fwconfig.ValidQueryType(t) {
			errs = append(errs, fail("dns-query-log-types: %q is not a DNS query type", t))
		}
	}
	if lt := in.LeafAt("dhcp-server/lease-time"); lt != "" && num(in, "dhcp-server/lease-time") < 300 {
		errs = append(errs, fail("dhcp-lease-time: at least 300 seconds"))
	}
	errs = append(errs, checkServiceLimits(in)...)
	return append(errs, checkInstanceServices(c, in)...)
}

func normalizeInterface(c *Ctx, i *datastore.Node) error {
	kind := i.Leaf("type")
	old := c.old(i)
	if old != nil && old.Leaf("type") != kind {
		return fail("the kind of an interface can't change; make a new one")
	}
	renumber(c, i, old)
	if old != nil && old.Leaf("name") != i.Leaf("name") {
		renameDelegated(instanceOf(i), old.Leaf("name"), i.Leaf("name"))
	}
	if err := normalizeDelegatedRange(i); err != nil {
		return err
	}
	if i.Leaf("ipv4-mode") != fwconfig.ModeDHCP {
		clear(i, "dns-from-dhcp")
	}
	if on(i, "dns-from-dhcp") {
		// One per instance: taking the flag moves it here.
		for _, o := range instanceOf(i).Lists["interface"] {
			if o != i {
				clear(o, "dns-from-dhcp")
			}
		}
	}
	if kind != fwconfig.KindVLAN {
		clear(i, "parent", "vlan-id")
	}
	if kind != fwconfig.KindBridge {
		clear(i, "members")
	}
	// A WireGuard, OpenVPN or IPsec interface's settings are its vpn
	// entry's, made with it; another type has none.
	for _, l := range []string{fwconfig.KindWireGuard, fwconfig.KindOpenVPN, fwconfig.KindIPsec} {
		if kind != l {
			dropVPN(i, l)
		}
	}
	if kind == fwconfig.KindWireGuard {
		w := vpnOf(i, fwconfig.KindWireGuard, true)
		if w.Leaves["private-key"] == "" {
			priv, pub, err := wgkeys.Generate()
			if err != nil {
				return err
			}
			set(w, "private-key", priv)
			set(w, "public-key", pub)
		} else if pub, err := wgkeys.Public(w.Leaves["private-key"]); err == nil {
			// a pasted private key (a VPN provider's): its own public key
			set(w, "public-key", pub)
		}
	}
	if kind == fwconfig.KindIPsec {
		vpnOf(i, fwconfig.KindIPsec, true)
	}
	switch kind {
	case fwconfig.KindWireGuard, fwconfig.KindLoopback, fwconfig.Kind6in4, fwconfig.KindOpenVPN, fwconfig.KindIPsec:
		clear(i, "lldp")
	}
	if kind == fwconfig.KindLoopback {
		clear(i, "shape-egress", "shape-ingress", "mss-clamp", "rpf")
	}
	if !on(i, "mss-clamp") {
		clear(i, "mss-clamp-value")
	}
	if kind != fwconfig.Kind6in4 {
		clear(i, "tunnel-remote", "tunnel-local", "he-tunnel-id", "he-username", "he-update-key", "tunnel-default-route")
	} else if i.Leaf("he-tunnel-id") == "" {
		clear(i, "he-username", "he-update-key")
	}
	if kind != fwconfig.KindVXLAN {
		clear(i, "vxlan-vni", "vxlan-local", "vxlan-device", "vxlan-port", "vxlan-remotes")
	}
	switch i.Leaf("cluster-role") {
	case "":
		clear(i, "cluster-gateway", "peer-addresses")
	case models.ClusterLink:
		// Its addresses are link-local by node (fwconfig.HALinkAddress).
		clear(i, "cluster-gateway", "addresses", "peer-addresses", "ipv4-mode")
	}
	if !on(i, "dhcpv6") {
		clear(i, "dhcpv6-pd")
	}
	if kind == fwconfig.KindOpenVPN {
		if err := normalizeOpenVPN(c, i); err != nil {
			return err
		}
	}
	if !on(i, "dhcpv6-pd") {
		clear(i, "dhcpv6-pd-length")
	}
	return nil
}

func checkInterface(c *Ctx, i *datastore.Node) []error {
	var errs []error
	in := instanceOf(i)
	name, kind, mode := i.Leaf("name"), i.Leaf("type"), i.Leaf("ipv4-mode")
	switch {
	case name == "lo":
		errs = append(errs, fail("name: lo is the loopback device; make a loopback interface of another name"))
	case strings.HasPrefix(name, fwconfig.IFBPrefix):
		errs = append(errs, fail("name: %s names are for the shaping devices", fwconfig.IFBPrefix))
	case strings.HasPrefix(name, fwconfig.NAT64DevicePrefix):
		errs = append(errs, fail("name: %s names are for the NAT64 devices", fwconfig.NAT64DevicePrefix))
	case fwconfig.IsL3VNIName(name):
		errs = append(errs, fail("name: %s and %s names are for the VRFs' L3VNI devices", fwconfig.L3VNIDevicePrefix, fwconfig.L3VNIBridgePrefix))
	}
	if in.Entry("interface-zone", []string{name}) != nil {
		errs = append(errs, fail("name: an interface zone is named %s", name))
	}
	if in.EntryAt("routing/vrf", []string{name}) != nil {
		errs = append(errs, fail("name: a VRF is named %s", name))
	}
	if mode == fwconfig.ModeDHCP {
		switch kind {
		case fwconfig.KindLoopback, fwconfig.KindWireGuard, fwconfig.Kind6in4, fwconfig.KindIPsec:
			errs = append(errs, fail("%s interfaces have static addresses", kind))
		}
	}
	for _, a := range i.LeafLists["addresses"] {
		if fwconfig.IsDelegated(a) {
			d, _ := fwconfig.ParseDelegated(a)
			if d.Interface == name {
				if !on(i, "dhcpv6-pd") {
					errs = append(errs, fail("addresses: %s needs prefix delegation on this interface", a))
				}
			} else if o := in.Entry("interface", []string{d.Interface}); o == nil || !on(o, "dhcpv6-pd") {
				errs = append(errs, fail("addresses: %s: %s is not an interface of this virtual firewall with DHCPv6 prefix delegation", a, d.Interface))
			}
			for _, o := range in.Lists["interface"] {
				if o != i && slices.Contains(o.LeafLists["addresses"], a) {
					errs = append(errs, fail("addresses: %s is already on %s", a, o.Leaf("name")))
				}
			}
			continue
		}
		ip := netip.MustParsePrefix(a).Addr()
		if mode == fwconfig.ModeDHCP && ip.Is4() {
			errs = append(errs, fail("addresses: %s is an IPv4 address, and IPv4 comes from the DHCP client; remove it or make IPv4 static", a))
		}
		for _, o := range in.Lists["interface"] {
			if o == i {
				continue
			}
			for _, b := range o.LeafLists["addresses"] {
				if p, err := netip.ParsePrefix(b); err == nil && p.Addr() == ip {
					errs = append(errs, fail("addresses: %s is already on %s", ip, o.Leaf("name")))
				}
			}
		}
	}
	if on(i, "dhcpv6") {
		switch kind {
		case fwconfig.KindWireGuard, fwconfig.KindLoopback, fwconfig.Kind6in4, fwconfig.KindOpenVPN, fwconfig.KindIPsec:
			errs = append(errs, fail("%s interfaces have no DHCPv6 client", kind))
		}
		if i.Leaf("ipv6-accept-ra") != "true" {
			errs = append(errs, fail("the DHCPv6 client needs router advertisements accepted: the default route comes from them"))
		}
	}
	if l := num(i, "dhcpv6-pd-length"); l != 0 && (l < 32 || l > 64) {
		errs = append(errs, fail("dhcpv6-pd-length: 32-64, or none to let the server choose"))
	}
	if kind == fwconfig.KindVLAN {
		if v := num(i, "vlan-id"); v < 1 || v > 4094 {
			errs = append(errs, fail("vlan-id: 1-4094"))
		}
		if i.Leaf("parent") == "" {
			errs = append(errs, fail("parent: a VLAN needs its parent interface"))
		}
	}
	if m := num(i, "mss-clamp-value"); m != 0 && (m < fwconfig.MinMSS || m > fwconfig.MaxMSS) {
		errs = append(errs, fail("mss-clamp-value: 0 or %d-%d", fwconfig.MinMSS, fwconfig.MaxMSS))
	}
	for _, l := range []string{"shape-egress", "shape-ingress"} {
		if v := num(i, l); v < 0 || v > fwconfig.MaxShapeMbit {
			errs = append(errs, fail("%s: 0-%d Mbit/s", l, fwconfig.MaxShapeMbit))
		}
	}
	if kind == fwconfig.Kind6in4 {
		if mode == fwconfig.ModeDHCP {
			errs = append(errs, fail("6in4 tunnels have static addresses"))
		}
		if i.Leaf("tunnel-remote") == "" {
			errs = append(errs, fail("tunnel-remote: the server's IPv4 address (Server IPv4 Address at tunnelbroker.net)"))
		}
		if id := i.Leaf("he-tunnel-id"); id != "" {
			if !fwconfig.ValidTunnelID(id) {
				errs = append(errs, fail("he-tunnel-id: the number tunnelbroker.net shows as Tunnel ID"))
			}
			if !fwconfig.ValidTunnelUser(i.Leaf("he-username")) {
				errs = append(errs, fail("he-username: the tunnelbroker.net account's user name"))
			}
			if k := i.Leaf("he-update-key"); k == "" || !fwconfig.ValidUpdateKey(k) {
				errs = append(errs, fail("he-update-key: the tunnel's Update Key (Advanced tab at tunnelbroker.net), at most 128 characters"))
			}
		}
	}
	if kind == fwconfig.KindVXLAN {
		port, _ := strconv.Atoi(i.Leaf("vxlan-port"))
		x := &fwconfig.VXLAN{VNI: uint32(num(i, "vxlan-vni")), Local: i.Leaf("vxlan-local"), Device: i.Leaf("vxlan-device"), Port: port, Remotes: i.LeafLists["vxlan-remotes"]}
		for _, p := range fwconfig.CheckVXLAN(name, x) {
			errs = append(errs, fail("%s", p))
		}
	}
	if vrf := i.Leaf("vrf"); vrf != "" {
		for _, b := range in.Lists["interface"] {
			if b.Leaf("type") == fwconfig.KindBridge && slices.Contains(b.LeafLists["members"], name) {
				errs = append(errs, fail("vrf: %s is a member of bridge %s; put the bridge in the VRF", name, b.Leaf("name")))
			}
		}
	}
	if kind == fwconfig.KindOpenVPN {
		errs = append(errs, checkOpenVPN(c, i)...)
	}
	errs = append(errs, checkDelegatedDHCP(i)...)
	if role := i.Leaf("cluster-role"); role != "" {
		switch {
		case role == fwconfig.HARoleManagement && i.Leaf("cluster-gateway") == "":
			errs = append(errs, fail("ha-gateway: the management interface needs its gateway"))
		case kind != fwconfig.KindPhysical:
			errs = append(errs, fail("cluster-role: a physical interface only"))
		case mode == fwconfig.ModeDHCP:
			errs = append(errs, fail("cluster-role: the cluster's links have static addresses"))
		case i.Leaf("vrf") != "":
			errs = append(errs, fail("cluster-role: not on an interface in a VRF"))
		case !isHost(in):
			errs = append(errs, fail("cluster-role: on an interface of the firewall itself, not of a virtual firewall"))
		}
		for _, o := range in.Lists["interface"] {
			if o != i && o.Leaf("cluster-role") == role {
				errs = append(errs, fail("cluster-role: %s has it", o.Leaf("name")))
			}
		}
	}
	return errs
}

func normalizeWgPeer(c *Ctx, p *datastore.Node) error {
	old := c.old(p)
	if p.Leaves["public-key"] == "" && old == nil {
		// No key given: the client's key pair is made here, so the GUI can
		// hand out a complete client config.
		priv, pub, err := wgkeys.Generate()
		if err != nil {
			return err
		}
		psk, err := wgkeys.PresharedKey()
		if err != nil {
			return err
		}
		set(p, "client-private-key", priv)
		set(p, "public-key", pub)
		set(p, "preshared-key", psk)
	}
	if old != nil && old.Leaf("public-key") != p.Leaf("public-key") {
		clear(p, "client-private-key") // a pasted key replaces the generated pair
	}
	return nil
}

func checkWgPeer(c *Ctx, p *datastore.Node) []error {
	var errs []error
	if i := vpnInterface(p.Parent); i == nil || i.Leaf("type") != fwconfig.KindWireGuard {
		errs = append(errs, fail("a peer belongs to a WireGuard interface"))
	}
	if k := p.Leaf("public-key"); k == "" {
		errs = append(errs, fail("public-key: missing"))
	} else {
		for _, o := range p.Parent.Lists["peer"] {
			if o != p && o.Leaf("public-key") == k {
				errs = append(errs, fail("public-key: peer %s has it", o.Leaf("name")))
			}
		}
	}
	if len(p.LeafLists["allowed-ips"]) == 0 {
		errs = append(errs, fail("allowed-ips: at least one CIDR (the peer's tunnel address, e.g. 10.99.0.2/32)"))
	}
	for _, n := range p.LeafLists["networks"] {
		if pfx, err := netip.ParsePrefix(n); err == nil && pfx.Bits() == 0 {
			errs = append(errs, fail("networks: %s would be a default route; add a static route through the interface instead", n))
		}
	}
	return errs
}

// ifaceNames are the names a rule may use for an interface of in: its
// interfaces and the ends of its links.
func ifaceNames(c *Ctx, in *datastore.Node) map[string]bool {
	out := map[string]bool{}
	for _, i := range in.Lists["interface"] {
		out[i.Leaf("name")] = true
	}
	name := instName(in)
	for _, l := range c.T.Root.Lists["link"] {
		if l.Leaf("instance-a") == name {
			out[l.Leaf("interface-a")] = true
		}
		if l.Leaf("instance-b") == name {
			out[l.Leaf("interface-b")] = true
		}
	}
	return out
}

// checkIfaceList checks a list of interface and interface zone names of
// in.
func checkIfaceList(c *Ctx, in *datastore.Node, leaf string, list []string) []error {
	var errs []error
	names := ifaceNames(c, in)
	for _, s := range list {
		if !names[s] && in.Entry("interface-zone", []string{s}) == nil {
			errs = append(errs, fail("%s: %q is not an interface or interface zone of this virtual firewall", leaf, s))
		}
	}
	return errs
}

func checkInterfaceZone(c *Ctx, z *datastore.Node) []error {
	in := instanceOf(z)
	var errs []error
	names := ifaceNames(c, in)
	if names[z.Leaf("name")] {
		errs = append(errs, fail("name: %s is an interface of this virtual firewall", z.Leaf("name")))
	}
	for _, s := range z.LeafLists["interfaces"] {
		if !names[s] {
			errs = append(errs, fail("interfaces: %q is not an interface of this virtual firewall", s))
		}
	}
	return errs
}

func checkStaticNeighbour(c *Ctx, n *datastore.Node) []error {
	a := netip.MustParseAddr(n.Leaf("address"))
	if a.IsMulticast() || a.IsUnspecified() {
		return []error{fail("address: %s is not a host's address", a)}
	}
	return nil
}

// checkRoute of a static route's next hop or interface.
func checkRoute(c *Ctx, r *datastore.Node) []error {
	var errs []error
	gw, bfd := r.Leaf("gateway"), on(r, "bfd")
	if bfd {
		if gw == "" {
			errs = append(errs, fail("bfd: BFD watches the gateway; a route with BFD needs one"))
		}
		if num(r, "metric") > 255 {
			errs = append(errs, fail("metric: with BFD, the metric is FRR's administrative distance: 0-255"))
		}
		if vrfOf(r) != "" {
			errs = append(errs, fail("bfd: a route with BFD can't be in a VRF"))
		}
	}
	return errs
}

func checkPolicyRoute(c *Ctx, r *datastore.Node) []error {
	in := instanceOf(r)
	errs := checkIfaceList(c, in, "in-interfaces", r.LeafLists["in-interfaces"])
	errs = append(errs, checkIPListRefs(c, r, "src-addrs", "dst-addrs")...)
	errs = append(errs, checkVPNRefs(c, r, "src-addrs", "dst-addrs")...)
	errs = append(errs, checkServices(c, r)...)
	if name := r.Leaf("interface"); name != "" {
		if i := in.Entry("interface", []string{name}); i != nil && i.Leaf("vrf") != "" {
			errs = append(errs, fail("interface: %s is in VRF %s; policy routes use the main table", name, i.Leaf("vrf")))
		}
	}
	return errs
}

func checkLink(c *Ctx, l *datastore.Node) []error {
	var errs []error
	a, b := l.Leaf("instance-a"), l.Leaf("instance-b")
	if a == b {
		return []error{fail("a link connects two different virtual firewalls")}
	}
	ia, ib := instanceNamed(c.T, a), instanceNamed(c.T, b)
	for _, end := range []struct {
		in    *datastore.Node
		iface string
		side  string
	}{{ia, l.Leaf("interface-a"), "interface-a"}, {ib, l.Leaf("interface-b"), "interface-b"}} {
		if end.in == nil {
			continue
		}
		if end.in.Entry("interface-zone", []string{end.iface}) != nil {
			errs = append(errs, fail("%s: an interface zone is named %s", end.side, end.iface))
		}
		if end.in.EntryAt("routing/vrf", []string{end.iface}) != nil {
			errs = append(errs, fail("%s: a VRF is named %s", end.side, end.iface))
		}
		if end.in.Entry("interface", []string{end.iface}) != nil {
			errs = append(errs, fail("%s: %s is an interface of %s", end.side, end.iface, instName(end.in)))
		}
	}
	return errs
}

// renameDelegated rewrites the addresses in the prefix delegated to the
// interface old to name it new.
func renameDelegated(in *datastore.Node, old, new string) {
	for _, o := range in.Lists["interface"] {
		for j, a := range o.LeafLists["addresses"] {
			if d, err := fwconfig.ParseDelegated(a); err == nil && d.Interface == old {
				d.Interface = new
				o.LeafLists["addresses"][j] = d.String()
			}
		}
	}
}

// normalizeDelegatedRange writes the delegated prefix DHCPv6 range's host
// parts canonical ("1000" is "::1000").
func normalizeDelegatedRange(i *datastore.Node) error {
	for _, l := range []string{"delegated-range-start", "delegated-range-end"} {
		v, ok := i.Leaves[l]
		if !ok || v == "" {
			continue
		}
		if !strings.HasPrefix(v, "::") {
			v = "::" + v
		}
		h, err := fwconfig.ParseHostPart(v)
		if err != nil {
			return fail("%s: %v", l, err)
		}
		var b [16]byte
		binary.BigEndian.PutUint64(b[8:], h)
		i.Leaves[l] = netip.AddrFrom16(b).String()
	}
	return nil
}

// checkDelegatedDHCP: the range has both ends, in order, and DHCPv6 in a
// delegated prefix needs an address of the interface's in one, a /64.
func checkDelegatedDHCP(i *datastore.Node) []error {
	var errs []error
	start, end := i.Leaf("delegated-range-start"), i.Leaf("delegated-range-end")
	if (start == "") != (end == "") {
		errs = append(errs, fail("delegated-range-start: the range needs both start and end"))
	} else if start != "" {
		s, _ := fwconfig.ParseHostPart(start)
		e, _ := fwconfig.ParseHostPart(end)
		if s > e {
			errs = append(errs, fail("delegated-range-start: after the end"))
		}
	}
	if on(i, "delegated-dhcp") {
		ok := false
		for _, a := range i.LeafLists["addresses"] {
			if d, err := fwconfig.ParseDelegated(a); err == nil && d.Bits == 64 {
				ok = true
			}
		}
		if !ok {
			errs = append(errs, fail("delegated-dhcp: DHCPv6 in a delegated prefix needs an address of this interface's in one, as a /64: <wan0>:2000::1/64"))
		}
	}
	return errs
}

// normalizeLink: a link end renamed is renamed in the lists of interfaces
// of its instance (rules, NAT rules, policy routes, zones), which name it
// as they name interfaces.
func normalizeLink(c *Ctx, l *datastore.Node) error {
	old := c.old(l)
	if old == nil {
		return nil
	}
	for _, end := range []string{"a", "b"} {
		from, to := old.Leaf("interface-"+end), l.Leaf("interface-"+end)
		in := instanceNamed(c.T, l.Leaf("instance-"+end))
		if from == to || in == nil {
			continue
		}
		renameIfaceRefs(in, from, to)
	}
	return nil
}

// renameIfaceRefs renames an interface name in the instance's lists of
// interface names.
func renameIfaceRefs(in *datastore.Node, from, to string) {
	for _, list := range []string{"firewall/rules/rule", "firewall/nat/rule", "routing/policy-route", "interface-zone"} {
		for _, e := range in.ListAt(list) {
			for _, leaf := range []string{"in-interfaces", "out-interfaces", "interfaces"} {
				for i, v := range e.LeafLists[leaf] {
					if v == from {
						e.LeafLists[leaf][i] = to
					}
				}
			}
		}
	}
}

// vpnOf is the vpn entry (list wireguard or openvpn) of the interface i,
// made where missing with create; nil when it isn't there.
func vpnOf(i *datastore.Node, list string, create bool) *datastore.Node {
	if i == nil {
		return nil
	}
	in := instanceOf(i)
	if e := in.EntryAt("vpn/"+list, []string{i.Leaf("name")}); e != nil || !create {
		return e
	}
	return in.AddEntryAt("vpn/"+list, map[string]string{"interface": i.Leaf("name")})
}

// dropVPN removes the vpn entry (list) of the interface i.
func dropVPN(i *datastore.Node, list string) {
	if v := instanceOf(i).NodeAt("vpn"); v != nil {
		v.Lists[list] = slices.DeleteFunc(v.Lists[list], func(e *datastore.Node) bool { return e.Leaf("interface") == i.Leaf("name") })
	}
}

// vpnInterface is the interface of a vpn entry, nil when there is none.
func vpnInterface(e *datastore.Node) *datastore.Node {
	return instanceOf(e).Entry("interface", []string{e.Leaf("interface")})
}
