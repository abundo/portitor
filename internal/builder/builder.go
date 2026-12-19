// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package builder turns portitor-config's configuration into the fwconfig.Document
// that portitor-agent applies. It resolves references (instance ids to names,
// DHCP prefixes to serving interfaces, names of hosts and services) and
// reports what it cannot resolve; fwconfig.Validate does the rest.
package builder

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/abundo/portitor/internal/confview"
	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/datastore/sqlmap"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/netobj"
	"github.com/abundo/portitor/models"
)

type data struct {
	*confview.View
	ldapServers []models.LdapServer
	// The users, role members and the directory's group mappings, for
	// OpenVPN's logins.
	users        []models.User
	roleMembers  []models.RoleMember
	roleMappings []models.LdapRoleMapping
	// tree is the configuration, for what has no rows (the firewall's
	// certificate authorities).
	tree *datastore.Tree
}

// Input is what the builder reads: the configuration tree, and the
// records for the ids of its entries.
type Input struct {
	Rec  Records
	Tree *datastore.Tree
}

// Records is what the builder reads besides the tree: the ids and names the
// mapping needs.
type Records interface {
	sqlmap.Source
}

func load(in Input) (*data, error) {
	v, err := confview.Load(in.Rec, in.Tree)
	if err != nil {
		return nil, err
	}
	d := &data{View: v, tree: in.Tree}
	d.ldapServers = v.LdapServers // the tree's: a document is a function of its tree
	// The users, memberships and mappings are the tree's too, in the
	// order the rows were made.
	d.roleMappings = slices.Clone(v.LdapRoleMappings)
	slices.SortStableFunc(d.roleMappings, func(a, b models.LdapRoleMapping) int { return int(a.ID) - int(b.ID) })
	d.users = slices.Clone(v.Users)
	slices.SortStableFunc(d.users, func(a, b models.User) int { return strings.Compare(a.Username, b.Username) })
	d.roleMembers = slices.Clone(v.RoleMembers)
	slices.SortStableFunc(d.roleMembers, func(a, b models.RoleMember) int { return int(a.ID) - int(b.ID) })
	return d, nil
}

// Build returns the document for generation. Problems found while
// resolving the configuration, and by fwconfig.Validate, come back as a
// *fwconfig.ValidationError alongside the (possibly incomplete) document.
func Build(in Input, generation int64) (*fwconfig.Document, error) {
	return build(in, generation, nil, 0)
}

// BuildFirewall is Build for one firewall: its instances, the links
// between them, its tasks, and every IP list. An HA secondary gets its
// primary's, with its own addresses on the pair's two links.
func BuildFirewall(in Input, generation int64, firewallID uint) (*fwconfig.Document, error) {
	return BuildFirewallInstances(in, generation, firewallID, nil)
}

// BuildFirewallInstances is BuildInstances for a firewall: only the named
// instances (nil: all) of those it runs, and no fwconfig.Validate when
// only is set.
func BuildFirewallInstances(in Input, generation int64, firewallID uint, only map[string]bool) (*fwconfig.Document, error) {
	// The firewalls are the tree's too.
	d, err := load(in)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(d.Firewalls, func(f models.Firewall) bool { return f.ID == firewallID })
	if i < 0 {
		return nil, fmt.Errorf("no firewall %d", firewallID)
	}
	fw := d.Firewalls[i]
	ha, haProblem := haBlock(d.Firewalls, &fw)
	runs := firewallID
	if fw.HAPrimaryID != nil {
		runs = *fw.HAPrimaryID
	}
	return buildPeer(in, d, generation, only, runs, fw.HAPrimaryID != nil, ha, haProblem)
}

// haBlock is the firewall's place in its HA pair, or nil outside one,
// with a problem when the pair can't reach each other's agents.
func haBlock(fws []models.Firewall, fw *models.Firewall) (*fwconfig.HA, string) {
	// The firewall's secondary, if it has one (the first, by id).
	secondary := slices.IndexFunc(fws, func(f models.Firewall) bool { return f.HAPrimaryID != nil && *f.HAPrimaryID == fw.ID })
	var peer models.Firewall
	ha := &fwconfig.HA{}
	switch {
	case fw.HAPrimaryID != nil:
		p := slices.IndexFunc(fws, func(f models.Firewall) bool { return f.ID == *fw.HAPrimaryID })
		if p < 0 {
			return nil, fmt.Sprintf("cluster: %s's primary is not there", fw.Name)
		}
		peer = fws[p]
		ha.Node, ha.Secret, ha.Epoch, ha.Preempt = fwconfig.HASecondary, fw.HASecret, fw.HAEpoch, peer.HAPreempt
		if peer.HAWitness == models.HAWitnessExternal {
			ha.WitnessSecret = peer.HAWitnessSecret
		}
	case secondary >= 0:
		peer = fws[secondary]
		ha.Node, ha.Secret, ha.Epoch, ha.Preempt = fwconfig.HAPrimary, peer.HASecret, peer.HAEpoch, fw.HAPreempt
		if fw.HAWitness == models.HAWitnessExternal {
			ha.WitnessSecret = fw.HAWitnessSecret
		}
	default:
		return nil, ""
	}
	if peer.ConfigURL != "" && peer.ConfigFingerprint != "" {
		ha.PeerConfig, ha.PeerConfigFingerprint = peer.ConfigURL, peer.ConfigFingerprint
	}
	ha.ConfigPort = configPort(fw.ConfigURL)
	ha.AgentPort = configPort(fw.AgentURL)
	ha.Peer, ha.PeerFingerprint = peer.AgentURL, peer.AgentFingerprint
	if u, err := url.Parse(ha.Peer); err == nil {
		if a, err := netip.ParseAddr(u.Hostname()); (err == nil && a.IsLoopback()) || u.Hostname() == "localhost" {
			return nil, fmt.Sprintf("cluster: %s's agent URL is a loopback address, which %s can't reach; set its address on the network", peer.Name, fw.Name)
		}
	}
	if ha.PeerFingerprint == "" {
		return nil, fmt.Sprintf("cluster: %s needs its agent's certificate fingerprint, which %s pins", peer.Name, fw.Name)
	}
	return ha, ""
}

// configPort is the port of a portitor-config URL (https://host[:port]),
// 0 for none.
func configPort(s string) int {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return 0
	}
	if u.Port() == "" {
		return 443
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}

// BuildInstances builds only the named instances, for a deploy that
// changes those and keeps the rest as deployed: no links, IP lists or
// tasks, and no fwconfig.Validate (the caller validates the document it
// merges them into). Problems resolving the configuration come back as a
// *fwconfig.ValidationError alongside the document.
func BuildInstances(in Input, generation int64, only map[string]bool) (*fwconfig.Document, error) {
	return build(in, generation, only, 0)
}

// build builds the instances in only (nil: all) on the firewall (0: all).
func build(in Input, generation int64, only map[string]bool, firewallID uint) (*fwconfig.Document, error) {
	return buildPeer(in, nil, generation, only, firewallID, false, nil, "")
}

// buildPeer is build, for the firewall's HA secondary when peer is set,
// with the host's HA block (and a problem with it).
func buildPeer(in Input, d *data, generation int64, only map[string]bool, firewallID uint, peer bool, ha *fwconfig.HA, haProblem string) (*fwconfig.Document, error) {
	if d == nil {
		var err error
		if d, err = load(in); err != nil {
			return nil, err
		}
	}
	var problems []string
	addf := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if haProblem != "" {
		problems = append(problems, haProblem)
	}
	var pair haPair
	if ha != nil {
		pair = pairLinks(d, firewallID, peer, ha, addf)
	}

	ifaceByID := map[uint]models.Interface{}
	for _, i := range d.Interfaces {
		ifaceByID[i.ID] = i
	}
	instName := map[uint]string{}
	for _, in := range d.Instances {
		instName[in.ID] = in.Name
	}
	// Named hosts/prefixes are expanded here; the agent sees addresses only.
	objs := netobj.New(d.AddressObjects, d.AddressLists...)
	failed := false // set by expand and expandServices; callers drop what they failed on
	expand := func(where string, fn func([]string) ([]string, error), list []string) []string {
		out, err := fn(list)
		if err != nil {
			addf("%s: %v", where, err)
			failed = true
		}
		return out
	}
	// And custom port names: the agent sees their numbers.
	portNames := make(map[string]int, len(d.PortNames))
	for _, p := range d.PortNames {
		portNames[p.Name] = p.Port
	}
	// So are services: the agent sees protocol matches only.
	services := netobj.NewServices(d.Services)
	expandServices := func(where string, names []string) []fwconfig.ServiceMatch {
		out, err := services.Expand(names)
		if err != nil {
			addf("%s: %v", where, err)
			failed = true
		}
		return out
	}

	doc := &fwconfig.Document{Version: fwconfig.Version, Generation: generation, Instances: []fwconfig.Instance{}, Links: []fwconfig.Link{}, HA: ha}

	onFirewall := map[uint]bool{}
	needRuleset := false
	for _, mi := range d.Instances {
		if firewallID != 0 && mi.FirewallID != firewallID {
			continue
		}
		onFirewall[mi.ID] = true
		if only != nil && !only[mi.Name] {
			continue
		}
		in := fwconfig.Instance{
			Name:    mi.Name,
			Default: mi.IsDefault,
			Rules:   []fwconfig.Rule{},
			NAT:     []fwconfig.NATRule{},
			Routes:  []fwconfig.Route{},
		}
		for _, c := range []string{fwconfig.ChainInput, fwconfig.ChainForward, fwconfig.ChainOutput} {
			if contains(mi.LogDrops, c) {
				in.LogDrops = append(in.LogDrops, c)
			}
			if contains(mi.LogInvalid, c) {
				in.LogInvalid = append(in.LogInvalid, c)
			}
		}
		if d.Settings.DropIPOptionsInput {
			in.DropIPOptions = append(in.DropIPOptions, fwconfig.ChainInput)
		}
		if d.Settings.DropIPOptionsForward {
			in.DropIPOptions = append(in.DropIPOptions, fwconfig.ChainForward)
		}
		for _, svc := range mi.LogAuto {
			if !contains(in.LogAuto, svc) {
				in.LogAuto = append(in.LogAuto, svc)
			}
		}
		// IPAM: the instance's (outside the VRFs) and its VRFs' (rows of
		// a VRF have the VRF, not the instance).
		ipamVRF := map[uint]string{}
		for _, v := range d.Vrfs {
			if v.InstanceID == mi.ID {
				ipamVRF[v.ID] = v.Name
			}
		}
		mine := func(instanceID uint, vrfID *uint) bool {
			if vrfID != nil {
				_, ok := ipamVRF[*vrfID]
				return ok
			}
			return instanceID == mi.ID
		}
		var prefixes []models.IpamPrefix
		for _, p := range d.IpamPrefixes {
			if mine(p.InstanceID, p.VrfID) {
				prefixes = append(prefixes, p)
			}
		}
		var addrs []models.IpamAddress
		for _, a := range d.IpamAddresses {
			if mine(a.InstanceID, a.VrfID) {
				addrs = append(addrs, a)
			}
		}
		// The IPAM ranges: a filter rule may name one (ruleObjs), and
		// those with DHCP are pools of the prefix they are in.
		var ranges []models.IpamRange
		rangeNets := map[string][]netip.Prefix{}
		for _, r := range d.IpamRanges {
			if !mine(r.InstanceID, r.VrfID) {
				continue
			}
			ranges = append(ranges, r)
			if a, err1 := netip.ParseAddr(r.Start); err1 == nil {
				if b, err2 := netip.ParseAddr(r.End); err2 == nil {
					rangeNets[r.Name] = netobj.RangePrefixes(a, b)
				}
			}
		}
		ruleObjs := objs.With(rangeNets)

		in.InterfaceZones = []fwconfig.InterfaceZone{}
		for _, z := range d.InterfaceZones {
			if z.InstanceID == mi.ID {
				in.InterfaceZones = append(in.InterfaceZones, fwconfig.InterfaceZone{Name: z.Name, Interfaces: append([]string{}, z.Interfaces...)})
			}
		}

		for _, mif := range d.Interfaces {
			if mif.InstanceID != mi.ID {
				continue
			}
			var mac string
			if ha != nil && mif.Kind == fwconfig.KindPhysical && mif.HaRole == "" {
				mac = fwconfig.DeriveHAMAC(ha.Secret, mif.Name)
			}
			ifc := fwconfig.Interface{
				Name:          mif.Name,
				Kind:          mif.Kind,
				Description:   mif.Description,
				Enabled:       mif.Enabled,
				Parent:        mif.Parent,
				VLANID:        mif.VlanID,
				Members:       []string(mif.Members),
				VRF:           mif.Vrf,
				MTU:           mif.Mtu,
				IPv4Mode:      mif.Ipv4Mode,
				Addresses:     []string(mif.Addresses),
				IPv6AcceptRA:  mif.Ipv6AcceptRA,
				HARole:        haRole(mif.HaRole),
				HAGateway:     pair.mgmtGateway(mif.HaGateway),
				HAGatewayPeer: mif.HaGateway == fwconfig.HAGatewayPeer && mif.HaRole == fwconfig.HARoleManagement,
				MAC:           mac,
				HAMonitor:     mac != "" && mif.HaMonitor,
				// Only meaningful for a DHCP client.
				DHCPNoDefaultRoute: mif.DhcpNoDefaultRoute && mif.Ipv4Mode == fwconfig.ModeDHCP,
				DHCPv6:             mif.Dhcpv6,
				DHCPv6PD:           mif.Dhcpv6 && mif.Dhcpv6Pd,
				LLDP:               mif.Lldp && mif.Kind != fwconfig.KindWireGuard && mif.Kind != fwconfig.KindLoopback && mif.Kind != fwconfig.Kind6in4,
				ShapeEgress:        mif.ShapeEgress,
				ShapeIngress:       mif.ShapeIngress,
				MSSClamp:           mif.MssClamp,
				RPF:                mif.Rpf,
			}
			if ifc.MSSClamp {
				ifc.MSSClampValue = mif.MssClampValue
			}
			if ifc.DHCPv6PD {
				ifc.DHCPv6PDLength = mif.Dhcpv6PdLength
			}
			if mif.Kind == fwconfig.KindWireGuard {
				wg := &fwconfig.WireGuard{PrivateKey: mif.WgPrivateKey, ListenPort: mif.WgListenPort, Peers: []fwconfig.WGPeer{}}
				for _, p := range d.WgPeers {
					if p.InterfaceID != mif.ID || !p.Enabled {
						continue
					}
					wg.Peers = append(wg.Peers, fwconfig.WGPeer{
						Name:         p.Name,
						PublicKey:    p.PublicKey,
						PresharedKey: p.PresharedKey,
						Endpoint:     p.Endpoint,
						AllowedIPs:   []string(p.AllowedIPs),
						Networks:     []string(p.Networks),
						Keepalive:    p.Keepalive,
					})
				}
				for i := range wg.Peers {
					wg.Peers[i].AllowedIPs = expand(fmt.Sprintf("instance %s: %s peer %s: allowed IPs", mi.Name, mif.Name, wg.Peers[i].Name), objs.Prefixes, wg.Peers[i].AllowedIPs)
					if len(wg.Peers[i].Networks) > 0 {
						wg.Peers[i].Networks = expand(fmt.Sprintf("instance %s: %s peer %s: networks", mi.Name, mif.Name, wg.Peers[i].Name), objs.Prefixes, wg.Peers[i].Networks)
					}
				}
				ifc.WireGuard = wg
			}
			if mif.Kind == fwconfig.KindVXLAN {
				ifc.VXLAN = &fwconfig.VXLAN{VNI: mif.VxlanVni, Local: mif.VxlanLocal, Device: mif.VxlanDevice, Port: mif.VxlanPort,
					Remotes: slices.Clone([]string(mif.VxlanRemotes))}
			}
			if mif.Kind == fwconfig.Kind6in4 {
				ifc.Tunnel = &fwconfig.Tunnel6in4{Remote: mif.TunnelRemote, Local: mif.TunnelLocal}
				if mif.HeTunnelID != "" {
					ifc.Tunnel.TunnelBroker = &fwconfig.TunnelBroker{TunnelID: mif.HeTunnelID, Username: mif.HeUsername, UpdateKey: mif.HeUpdateKey}
				}
			}
			in.Interfaces = append(in.Interfaces, ifc)
		}

		// A filter rule's address lists become the instance's address sets
		// ("$name"), each expanded once; other names expand into the rule.
		ruleAddrs := func(list []string) ([]string, error) {
			var out []string
			for _, e := range list {
				if !objs.IsList(e) {
					x, err := ruleObjs.Expand([]string{e})
					if err != nil {
						return nil, err
					}
					for _, a := range x {
						if !slices.Contains(out, a) {
							out = append(out, a)
						}
					}
					continue
				}
				if in.AddressSet(e) == nil {
					addrs, err := objs.Expand([]string{e})
					if err != nil {
						return nil, err
					}
					in.AddressSets = append(in.AddressSets, fwconfig.AddressSet{Name: e, Addresses: addrs})
				}
				if ref := fwconfig.AddressSetRef + e; !slices.Contains(out, ref) {
					out = append(out, ref)
				}
			}
			return out, nil
		}
		for _, r := range d.Rules {
			if r.InstanceID != mi.ID || !r.Enabled {
				continue
			}
			if r.IsNote() {
				// A group heading reaches the agent as a comment.
				desc := r.Description
				if r.Kind == models.RuleKindGroup && desc != "" {
					desc = "group: " + desc
				}
				in.Rules = append(in.Rules, fwconfig.Rule{Chain: r.Chain, Kind: fwconfig.RuleKindComment, Description: desc})
				continue
			}
			where := fmt.Sprintf("instance %s: rule %d", mi.Name, len(in.Rules)+1)
			failed = false
			rule := fwconfig.Rule{
				ID:            ruleID(r.ID),
				Chain:         r.Chain,
				InInterfaces:  []string(r.InInterfaces),
				OutInterfaces: []string(r.OutInterfaces),
				Family:        r.Family,
				SrcAddrs:      expand(where+": source", ruleAddrs, r.SrcAddrs),
				DstAddrs:      expand(where+": destination", ruleAddrs, r.DstAddrs),
				Services:      expandServices(where+": services", r.Services),
				Action:        r.Action,
				Log:           r.Log,
				NoCounter:     !r.Counter,
				IDS:           r.Ids,
				RateLimit:     r.RateLimit,
				Description:   r.Description,
			}
			if r.SynProxy {
				rule.SynProxy = &fwconfig.SynProxy{MSS: r.SynProxyMSS, WScale: r.SynProxyWScale}
			}
			if len(r.Applications) > 0 {
				// on-unknown has a default, which a rule without
				// applications leaves out.
				rule.Applications, rule.OnUnknown = []string(r.Applications), r.OnUnknown
			}
			// An unresolved name must not leave an emptier (wider) match.
			if !failed {
				in.Rules = append(in.Rules, rule)
			}
		}
		// The rate limits of the services that are switched on to them.
		serviceLimit := map[string]string{}
		for _, l := range d.RateLimits {
			if l.InstanceID == mi.ID && l.Service != "" {
				serviceLimit[l.Service] = l.Name
			}
		}
		for s, on := range map[string]bool{"dns": mi.DnsRateLimit, "dhcp": mi.DhcpRateLimit, "ntp": mi.NtpRateLimit} {
			if !on {
				delete(serviceLimit, s)
			}
		}
		for _, l := range d.RateLimits {
			if l.InstanceID == mi.ID {
				in.RateLimits = append(in.RateLimits, fwconfig.RateLimit{
					Name: l.Name, Rate: l.Rate, Unit: l.Unit, Per: l.Per, Burst: l.Burst,
					PerSource: l.PerSource, Connections: l.Connections, Shape: l.Shape,
				})
			}
		}
		for _, n := range d.NatRules {
			if n.InstanceID != mi.ID || !n.Enabled {
				continue
			}
			where := fmt.Sprintf("instance %s: nat rule %d", mi.Name, len(in.NAT)+1)
			failed = false
			rule := fwconfig.NATRule{
				Kind:          n.Kind,
				InInterfaces:  []string(n.InInterfaces),
				OutInterfaces: []string(n.OutInterfaces),
				Protocol:      n.Protocol,
				SrcAddrs:      expand(where+": source", objs.Expand, n.SrcAddrs),
				DstAddrs:      expand(where+": destination", objs.Expand, n.DstAddrs),
				DstPorts:      resolvePortNames(n.DstPorts, portNames),
				ToPort:        n.ToPort,
				Hairpin:       n.Hairpin,
				Description:   n.Description,
				ID:            uint32(n.ID),
				NoCounter:     !n.Counter,
			}
			if failed {
				continue
			}
			if n.Kind == fwconfig.NATMasquerade {
				in.NAT = append(in.NAT, rule)
				continue
			}
			// A target host with an IPv4 and an IPv6 address becomes one
			// rule per IP version.
			targets, err := objs.Host(n.ToAddr)
			if err != nil {
				addf("%s: target: %v", where, err)
			}
			for _, t := range targets {
				r := rule
				r.ToAddr = t
				if len(targets) > 1 && len(fwconfig.MatchFamilies(fwconfig.AddrFamily(t), r.Protocol, r.SrcAddrs, r.DstAddrs)) == 0 {
					continue // the match addresses leave out this version
				}
				in.NAT = append(in.NAT, r)
			}
		}
		// A 6in4 tunnel's default route: the tunnel is point to point, so
		// no gateway.
		for _, mif := range d.Interfaces {
			if mif.InstanceID == mi.ID && mif.Kind == fwconfig.Kind6in4 && mif.TunnelDefaultRoute && mif.Enabled {
				in.Routes = append(in.Routes, fwconfig.Route{Destination: "::/0", Interface: mif.Name, Metric: fwconfig.TunnelRouteMetric})
			}
		}
		vrfName := map[uint]string{}
		for _, v := range d.Vrfs {
			if v.InstanceID == mi.ID {
				vrfName[v.ID] = v.Name
				in.VRFs = append(in.VRFs, fwconfig.VRF{Name: v.Name, Table: v.RouteTable, Description: v.Description, EVPN: v.EVPN()})
			}
		}
		for _, r := range d.Routes {
			if r.InstanceID != mi.ID || !r.Enabled {
				continue
			}
			where := fmt.Sprintf("instance %s: route %s", mi.Name, r.Destination)
			dests := []string{r.Destination}
			if r.Destination != "default" {
				dests = expand(where+": destination", objs.Prefixes, dests)
			}
			var gateways []string
			if r.Gateway != "" {
				var err error
				if gateways, err = objs.Host(r.Gateway); err != nil {
					addf("%s: gateway: %v", where, err)
					continue
				}
			}
			// Named destinations and gateways may cover both IP versions:
			// one route per destination, via the gateway of its version.
			for _, dst := range dests {
				fam := fwconfig.AddrFamily(dst)
				route := fwconfig.Route{Destination: dst, Metric: r.Metric, BFD: r.Bfd}
				if r.InterfaceID != nil {
					route.Interface = ifaceByID[*r.InterfaceID].Name
				}
				if r.VrfID != nil {
					route.VRF = vrfName[*r.VrfID]
				}
				if len(gateways) == 0 {
					in.Routes = append(in.Routes, route)
					continue
				}
				matched := false
				for _, gw := range gateways {
					if dst == "default" || fam == "" || fwconfig.AddrFamily(gw) == fam {
						route.Gateway = gw
						in.Routes = append(in.Routes, route)
						matched = true
					}
				}
				if !matched {
					addf("%s: gateway %s has no address of the same IP version as %s", where, r.Gateway, dst)
				}
			}
		}

		for _, r := range d.PolicyRoutes {
			if r.InstanceID != mi.ID || !r.Enabled {
				continue
			}
			where := fmt.Sprintf("instance %s: policy route %d", mi.Name, len(in.PolicyRoutes)+1)
			failed = false
			pr := fwconfig.PolicyRoute{
				InInterfaces: []string(r.InInterfaces),
				Family:       r.Family,
				SrcAddrs:     expand(where+": source", ruleAddrs, r.SrcAddrs),
				DstAddrs:     expand(where+": destination", ruleAddrs, r.DstAddrs),
				Services:     expandServices(where+": services", r.Services),
				Description:  r.Description,
			}
			if r.Gateway != "" {
				gws, err := objs.Host(r.Gateway)
				if err != nil {
					addf("%s: gateway: %v", where, err)
					continue
				}
				pr.Gateways = gws
			}
			if r.InterfaceID != nil {
				pr.Interface = ifaceByID[*r.InterfaceID].Name
			}
			// An unresolved name must not leave a wider match.
			if !failed {
				in.PolicyRoutes = append(in.PolicyRoutes, pr)
			}
		}

		for _, n := range d.StaticNeighbours {
			ifc, ok := ifaceByID[n.InterfaceID]
			if n.InstanceID != mi.ID || !n.Enabled || !ok || !ifc.Enabled {
				continue
			}
			in.StaticNeighbours = append(in.StaticNeighbours, fwconfig.StaticNeighbour{Interface: ifc.Name, Address: n.Address, MAC: n.MAC})
		}

		// DNS: zones, records from the zone and from IPAM names.
		in.DNS = fwconfig.DNSServer{
			Enabled:          true,
			Upstream:         mi.DnsUpstream,
			ForwardMode:      mi.DnsForwardMode,
			DNSSECValidation: mi.DnsDnssecValidation,
			AllowRecursion:   expand("instance "+mi.Name+": dns allow recursion", objs.Prefixes, mi.DnsAllowRecursion),
			RateLimit:        serviceLimit["dns"],
			Zones:            []fwconfig.DNSZone{},
		}
		if mi.Dns64 {
			in.DNS.DNS64 = mi.Nat64Prefix
		}
		for _, b := range d.DnsBlocklists {
			if b.InstanceID == mi.ID && b.Enabled {
				in.DNS.Blocklists = append(in.DNS.Blocklists, fwconfig.DNSBlocklist{Name: b.Name, URLs: b.Urls, Key: b.AuthKey, Action: b.Action, Refresh: b.Refresh})
			}
		}
		if len(in.DNS.Blocklists) > 0 {
			in.DNS.BlocklistAllow = mi.DnsBlocklistAllow
		}
		if mi.DnsQueryLog {
			in.DNS.QueryLog = &fwconfig.DNSQueryLog{
				Clients: expand("instance "+mi.Name+": dns query log clients", objs.Prefixes, mi.DnsQueryLogClients),
				Names:   mi.DnsQueryLogNames,
				Types:   mi.DnsQueryLogTypes,
			}
		}
		switch mi.DnsUpstream {
		case fwconfig.UpstreamForward, "":
			in.DNS.Forwarders = expand("instance "+mi.Name+": dns forwarders", objs.Hosts, mi.DnsForwarders)
		case fwconfig.UpstreamDHCP:
			for _, mif := range d.Interfaces {
				if mif.InstanceID == mi.ID && mif.DnsFromDhcp && mif.Ipv4Mode == fwconfig.ModeDHCP {
					in.DNS.DHCPInterface = mif.Name
				}
			}
			if in.DNS.DHCPInterface == "" {
				addf("instance %s: DNS upstream is the DHCP lease of an interface, but no DHCP client interface is chosen", mi.Name)
			}
		}
		if len(mi.ResolverServers) > 0 || mi.ResolverFromDhcp {
			if !mi.IsDefault {
				addf("instance %s: only the default instance has the host's resolver", mi.Name)
			} else {
				// Following a lease needs its interface (dns-from-dhcp, a DHCP
				// client); without one, as after the WAN went static, the
				// servers stand, and with none the file is left alone.
				r := &fwconfig.Resolver{Servers: mi.ResolverServers}
				if mi.ResolverFromDhcp {
					for _, mif := range d.Interfaces {
						if mif.InstanceID == mi.ID && mif.DnsFromDhcp && mif.Ipv4Mode == fwconfig.ModeDHCP {
							r.DHCPInterface = mif.Name
						}
					}
				}
				if len(r.Servers) > 0 || r.DHCPInterface != "" {
					in.Resolver = r
				}
			}
		}
		// interface -> its first IPv4 and first global IPv6 address, which
		// DHCP and router advertisements hand out as the DNS server.
		listenAddr := map[string]map[bool]string{}
		for _, ifc := range in.Interfaces {
			for _, mif := range d.Interfaces {
				if mif.InstanceID == mi.ID && mif.Name == ifc.Name && mif.DnsListen {
					in.DNS.ListenInterfaces = append(in.DNS.ListenInterfaces, ifc.Name)
				}
			}
			listenAddr[ifc.Name] = map[bool]string{}
			for _, a := range ifc.Addresses {
				if p, err := netip.ParsePrefix(a); err == nil && !p.Addr().IsLinkLocalUnicast() {
					if _, ok := listenAddr[ifc.Name][p.Addr().Is4()]; !ok {
						listenAddr[ifc.Name][p.Addr().Is4()] = p.Addr().String()
					}
				}
			}
		}
		var forwardZones []*fwconfig.DNSZone
		for _, z := range d.DnsZones {
			if z.InstanceID != mi.ID {
				continue
			}
			dz := fwconfig.DNSZone{Name: z.Name, Type: z.Type}
			if z.Type == fwconfig.ZoneForwardOnly {
				dz.Forwarders = expand("instance "+mi.Name+": dns zone "+z.Name+" forwarders", objs.Hosts, z.Forwarders)
				in.DNS.Zones = append(in.DNS.Zones, dz)
				continue
			}
			if z.DnsTemplateID != nil {
				dz.Template = d.addDNSTemplate(&in.DNS, *z.DnsTemplateID)
				if dz.Template == "" {
					addf("instance %s: dns zone %s: its DNS template no longer exists", mi.Name, z.Name)
				}
			}
			domain := ""
			for _, r := range d.DnsRecords {
				if r.ZoneID != z.ID {
					continue
				}
				switch r.Type {
				case models.DnsRecordComment:
				case models.DnsRecordDomain:
					domain = r.Name
				default:
					dz.Records = append(dz.Records, fwconfig.DNSRecord{Name: RecordName(domain, r.Name), TTL: r.Ttl, Type: r.Type, Value: r.Value, MAC: r.Mac})
				}
			}
			in.DNS.Zones = append(in.DNS.Zones, dz)
		}
		for i := range in.DNS.Zones {
			if in.DNS.Zones[i].Type == fwconfig.ZoneForward {
				forwardZones = append(forwardZones, &in.DNS.Zones[i])
			}
		}
		for _, a := range addrs {
			if a.DnsName == "" {
				if a.Mac != "" {
					addf("instance %s: address %s has a MAC but no DNS name; DHCP reservations are made from DNS records", mi.Name, a.Address)
				}
				continue
			}
			ip, err := netip.ParseAddr(a.Address)
			if err != nil {
				continue
			}
			zone, label := zoneFor(forwardZones, a.DnsName)
			if zone == nil {
				addf("instance %s: DNS name %s (address %s) is not inside any forward zone", mi.Name, a.DnsName, a.Address)
				continue
			}
			typ := "A"
			if ip.Is6() {
				typ = "AAAA"
			}
			zone.Records = append(zone.Records, fwconfig.DNSRecord{Name: label, Type: typ, Value: ip.String(), MAC: a.Mac})
		}
		// The addresses of the templates' nameservers, in the zone their
		// name is in (glue for a nameserver inside its own zone).
		for _, z := range d.DnsZones {
			if z.InstanceID != mi.ID || z.DnsTemplateID == nil {
				continue
			}
			for _, t := range d.DnsTemplates {
				if t.ID == *z.DnsTemplateID {
					addNameserverRecords(forwardZones, t.Nameservers)
				}
			}
		}

		// DHCP and IPv6 router advertisements: IPAM prefixes with DHCP or
		// RA on, served on the interface that has an address inside the
		// prefix (with the prefix's length). Several on one interface
		// are served together (render.DHCPDConfig).
		in.DHCP = fwconfig.DHCPServer{Enabled: mi.DhcpEnabled, DomainName: mi.DhcpDomainName, LeaseTime: mi.DhcpLeaseTime, RateLimit: serviceLimit["dhcp"], Subnets: []fwconfig.DHCPSubnet{}}
		raIndex := map[string]int{}
		// servedOn is the interface (and its address) a prefix of the VRF
		// is served on: the one with an address in it of its length.
		servedOn := func(pfx netip.Prefix, vrf string) (serveOn, gw string) {
			for _, ifc := range in.Interfaces {
				if ifc.VRF != vrf {
					continue // a prefix is served in its VRF
				}
				for _, a := range ifc.Addresses {
					if ap, err := netip.ParsePrefix(a); err == nil && pfx.Contains(ap.Addr()) && ap.Bits() == pfx.Bits() {
						return ifc.Name, ap.Addr().String()
					}
				}
			}
			return "", ""
		}
		vrfOf := func(id *uint) string {
			if id == nil {
				return ""
			}
			return ipamVRF[*id]
		}
		// A range with DHCP is a pool of the most specific prefix of its
		// IPAM that holds it and is served on an interface.
		rangePools := map[string][]fwconfig.DHCPPool{}
		for _, r := range ranges {
			if !r.DhcpEnabled || !mi.DhcpEnabled {
				continue
			}
			a, err1 := netip.ParseAddr(r.Start)
			b, err2 := netip.ParseAddr(r.End)
			if err1 != nil || err2 != nil {
				continue
			}
			vrf := vrfOf(r.VrfID)
			var home netip.Prefix
			for _, p := range prefixes {
				pfx, err := netip.ParsePrefix(p.Prefix)
				if err != nil || vrfOf(p.VrfID) != vrf || !pfx.Contains(a) || !pfx.Contains(b) || (home.IsValid() && pfx.Bits() <= home.Bits()) {
					continue
				}
				if on, _ := servedOn(pfx.Masked(), vrf); on != "" {
					home = pfx.Masked()
				}
			}
			if !home.IsValid() {
				addf("instance %s: DHCP for range %s: no interface has an address in a prefix holding it", mi.Name, r.Name)
				continue
			}
			key := vrf + " " + home.String()
			rangePools[key] = append(rangePools[key], fwconfig.DHCPPool{Start: a.String(), End: b.String()})
		}
		for _, p := range prefixes {
			pfx, err := netip.ParsePrefix(p.Prefix)
			if err != nil {
				continue
			}
			pfx = pfx.Masked()
			vrf := vrfOf(p.VrfID)
			pools := rangePools[vrf+" "+pfx.String()]
			delete(rangePools, vrf+" "+pfx.String()) // a prefix listed twice gets them once
			dhcp := (p.DhcpEnabled || len(pools) > 0) && mi.DhcpEnabled
			if !dhcp && !p.RaEnabled {
				continue
			}
			serveOn, gw := servedOn(pfx, vrf)
			if serveOn == "" {
				what := "DHCP"
				if !dhcp {
					what = "router advertisements"
				}
				addf("instance %s: %s for prefix %s: no interface has an address in it", mi.Name, what, pfx)
				continue
			}
			var dns []string
			for _, a := range expand(fmt.Sprintf("instance %s: prefix %s: DNS servers", mi.Name, pfx), objs.Hosts, p.DhcpDnsServers) {
				if fwconfig.AddrFamily(a) == fwconfig.AddrFamily(pfx.String()) {
					dns = append(dns, a)
				}
			}
			if len(dns) == 0 && contains(in.DNS.ListenInterfaces, serveOn) {
				if a := listenAddr[serveOn][pfx.Addr().Is4()]; a != "" {
					dns = []string{a}
				}
			}
			if dhcp {
				sub := fwconfig.DHCPSubnet{
					Prefix:     pfx.String(),
					Interface:  serveOn,
					Pools:      pools,
					DNSServers: dns,
				}
				if p.DhcpEnabled {
					sub.RangeStart, sub.RangeEnd = p.DhcpRangeStart, p.DhcpRangeEnd
				}
				if pfx.Addr().Is4() {
					if mif, ok := ifaceByName(d.Interfaces, mi.ID, serveOn); ok && mif.Xlat464 {
						sub.IPv6OnlyPreferred = fwconfig.IPv6OnlyWait
					}
					sub.Gateway = p.DhcpGateway
					if sub.Gateway == "" {
						sub.Gateway = gw
					}
				}
				in.DHCP.Subnets = append(in.DHCP.Subnets, sub)
			}
			if p.RaEnabled && pfx.Addr().Is6() {
				i, ok := raIndex[serveOn]
				if !ok {
					i = len(in.RA)
					raIndex[serveOn] = i
					in.RA = append(in.RA, fwconfig.RAInterface{Interface: serveOn})
				}
				ra := &in.RA[i]
				ra.Prefixes = append(ra.Prefixes, fwconfig.RAPrefix{Prefix: pfx.String(), Autonomous: p.RaSlaac})
				if dhcp {
					ra.Managed, ra.Other = true, true
				}
				for _, a := range dns {
					if !contains(ra.RDNSS, a) {
						ra.RDNSS = append(ra.RDNSS, a)
					}
				}
				if mi.DhcpDomainName != "" && !contains(ra.DNSSL, mi.DhcpDomainName) {
					ra.DNSSL = append(ra.DNSSL, mi.DhcpDomainName)
				}
			}
		}
		delegatedRA(&in, mi, d.Interfaces)
		for i, ra := range in.RA {
			if mif, ok := ifaceByName(d.Interfaces, mi.ID, ra.Interface); ok && mif.Xlat464 {
				in.RA[i].NAT64Prefix = mi.Nat64Prefix
			}
		}
		if mi.Nat64 {
			in.NAT64 = &fwconfig.NAT64{Prefix: mi.Nat64Prefix, Pool4: mi.Nat64Pool4}
			for _, ifc := range in.Interfaces {
				if mif, ok := ifaceByName(d.Interfaces, mi.ID, ifc.Name); ok && mif.Xlat464 {
					in.NAT64.Interfaces = append(in.NAT64.Interfaces, ifc.Name)
				}
			}
		}

		if mi.NtpEnabled {
			in.NTP = &fwconfig.NTP{
				Servers:   slices.Clone([]fwconfig.NTPServer(mi.NtpServers)),
				Allow:     expand("instance "+mi.Name+": ntp allow", objs.Prefixes, mi.NtpAllow),
				RateLimit: serviceLimit["ntp"],
			}
			for _, ifc := range in.Interfaces {
				if mif, ok := ifaceByName(d.Interfaces, mi.ID, ifc.Name); ok && mif.NtpServe {
					in.NTP.Interfaces = append(in.NTP.Interfaces, ifc.Name)
				}
			}
		}

		if mi.SnmpEnabled {
			in.SNMP = &fwconfig.SNMP{
				Location:  mi.SnmpLocation,
				Contact:   mi.SnmpContact,
				Allow:     expand("instance "+mi.Name+": snmp allow", objs.Prefixes, mi.SnmpAllow),
				Community: mi.SnmpCommunity,
			}
			for _, ifc := range in.Interfaces {
				if mif, ok := ifaceByName(d.Interfaces, mi.ID, ifc.Name); ok && mif.SnmpServe {
					in.SNMP.Interfaces = append(in.SNMP.Interfaces, ifc.Name)
				}
			}
			for i := range d.SnmpUsers {
				if u := &d.SnmpUsers[i]; u.InstanceID == mi.ID && u.Enabled {
					in.SNMP.Users = append(in.SNMP.Users, u.User())
				}
			}
		}

		in.AppFailClosed = mi.AppFailClosed
		if mi.IdsEnabled {
			in.IDS = &fwconfig.IDS{HomeNet: expand("instance "+mi.Name+": ids home net", objs.Prefixes, mi.IdsHomeNet)}
			needRuleset = true
		}
		if mi.IsDefault {
			// The firewall's syslog servers, sent the host's journal.
			for i := range d.SyslogServers {
				if s := &d.SyslogServers[i]; s.Enabled {
					if in.Syslog == nil {
						in.Syslog = &fwconfig.Syslog{}
					}
					in.Syslog.Servers = append(in.Syslog.Servers, s.Server())
				}
			}
		}

		for _, c := range d.DyndnsClients {
			if c.InstanceID != mi.ID || !c.Enabled {
				continue
			}
			ifc, ok := ifaceByID[c.InterfaceID]
			if !ok || ifc.InstanceID != mi.ID {
				addf("instance %s: DNS update %s: its interface is not in this instance", mi.Name, c.Name)
				continue
			}
			var recs []models.DyndnsRecord
			for _, r := range d.DyndnsRecords {
				if r.ClientID == c.ID {
					recs = append(recs, r)
				}
			}
			if len(recs) == 0 {
				// A new zone has no records yet: nothing to update.
				continue
			}
			in.DynDNS = append(in.DynDNS, DynDNS(&c, ifc.Name, recs))
		}

		for _, c := range d.Certificates {
			if c.InstanceID != mi.ID || !c.Enabled {
				continue
			}
			if c.Source == fwconfig.CertSourceImport {
				in.Certificates = append(in.Certificates, Certificate(&c, ""))
				continue
			}
			if c.Challenge == fwconfig.ChallengeDNS01 {
				i := slices.IndexFunc(d.DyndnsClients, func(dc models.DyndnsClient) bool {
					return c.DyndnsClientID != nil && dc.ID == *c.DyndnsClientID && dc.InstanceID == mi.ID
				})
				if i < 0 {
					addf("instance %s: certificate %s: its DNS update client is not in this instance", mi.Name, c.Name)
					continue
				}
				cert := Certificate(&c, "")
				cert.DNS01 = DNS01(&d.DyndnsClients[i])
				in.Certificates = append(in.Certificates, cert)
				continue
			}
			var ifc models.Interface
			if c.InterfaceID != nil {
				ifc = ifaceByID[*c.InterfaceID]
			}
			if ifc.ID == 0 || ifc.InstanceID != mi.ID {
				addf("instance %s: certificate %s: its interface is not in this instance", mi.Name, c.Name)
				continue
			}
			in.Certificates = append(in.Certificates, Certificate(&c, ifc.Name))
		}
		// OpenVPN, once the certificates are known.
		for i := range in.Interfaces {
			if ifc := &in.Interfaces[i]; ifc.Kind == fwconfig.KindOpenVPN {
				if mif, ok := ifaceByName(d.Interfaces, mi.ID, ifc.Name); ok {
					ifc.OpenVPN = d.openVPN(&mi, &mif, &in, addf)
				}
			}
			// IPsec too.
			if ifc := &in.Interfaces[i]; ifc.Kind == fwconfig.KindIPsec {
				if mif, ok := ifaceByName(d.Interfaces, mi.ID, ifc.Name); ok {
					ifc.IPsec = d.ipsec(&mi, &mif, addf)
				}
			}
		}
		if mi.AcmeProxyEnabled {
			in.ACMEProxy = d.acmeProxy(&mi, &in, func(where string, l []string) []string { return expand(where, objs.Prefixes, l) }, addf)
		}

		// The main table's routing, then each VRF's.
		in.BGP = d.bgp(mi.ID, nil)
		in.OSPF, in.OSPF6 = d.ospf(mi.ID, 2, nil), d.ospf(mi.ID, 3, nil)
		in.ISIS = d.isis(mi.ID, nil)
		for i := range in.VRFs {
			v := d.vrfByName(mi.ID, in.VRFs[i].Name)
			in.VRFs[i].BGP = d.bgp(mi.ID, v)
			in.VRFs[i].OSPF, in.VRFs[i].OSPF6 = d.ospf(mi.ID, 2, v), d.ospf(mi.ID, 3, v)
			in.VRFs[i].ISIS = d.isis(mi.ID, v)
		}
		for i := range d.VrrpRouters {
			if r := &d.VrrpRouters[i]; r.InstanceID == mi.ID {
				in.VRRP = append(in.VRRP, r.Router())
			}
		}
		// A disabled BFD interface is left out: no BFD there.
		for i := range d.BfdInterfaces {
			if b := &d.BfdInterfaces[i]; b.InstanceID == mi.ID && b.Enabled {
				bi := b.BFD()
				bi.DetectMultiplier = cmp.Or(bi.DetectMultiplier, mi.BfdDetectMultiplier)
				bi.ReceiveInterval = cmp.Or(bi.ReceiveInterval, mi.BfdReceiveInterval)
				bi.TransmitInterval = cmp.Or(bi.TransmitInterval, mi.BfdTransmitInterval)
				in.BFD = append(in.BFD, bi)
			}
		}
		if in.FRRRunning() {
			d.routingPolicy(&in, mi.ID)
		}

		// Over the HA link, which is the host's; a virtual firewall has a
		// device of its own on it.
		if ha != nil && pair.link != "" {
			if in.Default {
				in.ConntrackSync = &fwconfig.ConntrackSync{Interface: pair.link, This: pair.this, Peer: pair.peer}
			} else if mi.ID > math.MaxUint32 {
				addf("%s: no address left on the cluster link for its connections", in.Name)
			} else {
				id := uint32(mi.ID)
				p, q := fwconfig.HALinkAddress(ha.Node, id), fwconfig.HALinkAddress(otherNode(ha.Node), id)
				name := fwconfig.HASyncPrefix + strconv.FormatUint(uint64(mi.ID), 10)
				in.HASync = &fwconfig.HASync{Name: name, Parent: pair.link, Address: netip.PrefixFrom(p, fwconfig.HALinkBits).String()}
				in.ConntrackSync = &fwconfig.ConntrackSync{Interface: name, This: p.String(), Peer: q.String()}
			}
		}
		doc.Instances = append(doc.Instances, in)
	}
	// The integrity checks' settings, left out at their defaults (on, every
	// DefaultIntegrityRenderedMinutes), so the document stays the same.
	ig := fwconfig.Integrity{Off: !d.Settings.IntegrityCheck, RenderedMinutes: d.Settings.IntegrityRenderedMinutes,
		PackageHours: d.Settings.IntegrityPackageHours}
	if ig.RenderedMinutes == fwconfig.DefaultIntegrityRenderedMinutes {
		ig.RenderedMinutes = 0
	}
	if ig.PackageHours == fwconfig.DefaultIntegrityPackageHours {
		ig.PackageHours = 0
	}
	if ig != (fwconfig.Integrity{}) {
		doc.Integrity = &ig
	}
	doc.Events = d.eventOverrides()
	// The firewall's IDS ruleset (the host's settings), when one of its
	// virtual firewalls has an IDS; set before an instance admin's
	// partial build returns, whose instances may have the first one.
	if needRuleset {
		doc.IDSRuleset = &fwconfig.IDSRuleset{URL: fwconfig.DefaultIDSRulesetURL}
		for _, mi := range d.Instances {
			if mi.IsDefault && (firewallID == 0 || mi.FirewallID == firewallID) {
				if mi.IdsRulesetURL != "" {
					doc.IDSRuleset.URL = mi.IdsRulesetURL
				}
			}
		}
	}

	if only != nil {
		if len(problems) > 0 {
			return doc, &fwconfig.ValidationError{Problems: problems}
		}
		return doc, nil
	}
	for _, l := range d.Links {
		if a, b := onFirewall[l.InstanceAID], onFirewall[l.InstanceBID]; !a || !b {
			if a || b {
				addf("link %s: its virtual firewalls are on different firewalls", l.Name)
			}
			continue
		}
		doc.Links = append(doc.Links, fwconfig.Link{
			Name: l.Name,
			A:    fwconfig.LinkEnd{Instance: instName[l.InstanceAID], Interface: l.InterfaceA, Addresses: []string(l.AddressesA)},
			B:    fwconfig.LinkEnd{Instance: instName[l.InstanceBID], Interface: l.InterfaceB, Addresses: []string(l.AddressesB)},
		})
	}

	// IP lists stay references ("@name") in rules; the agent downloads
	// them.
	listName := map[uint]string{}
	for _, l := range d.IpLists {
		listName[l.ID] = l.Name
		doc.IPLists = append(doc.IPLists, fwconfig.IPList{
			Name: l.Name, Source: l.Source, URL: l.Url,
			Username: l.Username, Password: l.Password, APIKey: l.ApiKey,
			Countries: []string(l.Countries),
		})
	}
	for _, t := range d.Tasks {
		if !t.Enabled || (firewallID != 0 && t.FirewallID != firewallID) {
			continue
		}
		task := fwconfig.Task{Name: t.Name, Schedule: t.Schedule, Kind: t.Kind, Command: t.Command, Timeout: t.Timeout}
		if t.Kind == fwconfig.TaskIPList {
			if t.IpListID == nil || listName[*t.IpListID] == "" {
				addf("task %s: its IP list no longer exists", t.Name)
				continue
			}
			task.IPList = listName[*t.IpListID]
		}
		doc.Tasks = append(doc.Tasks, task)
	}
	// The directory, for the OpenVPN servers' and IPsec remote access's
	// password logins.
	for i := range doc.Instances {
		in := &doc.Instances[i]
		if len(in.OpenVPNServers()) > 0 || slices.ContainsFunc(in.IPsecTunnels(), func(ifc *fwconfig.Interface) bool {
			x := ifc.IPsec.RemoteAccess()
			return x != nil && x.Password
		}) {
			doc.Directory = d.directory()
			break
		}
	}
	doc.VPNRoles = d.vpnRoles(doc)

	if err := doc.Validate(); err != nil {
		if ve, ok := err.(*fwconfig.ValidationError); ok {
			problems = append(problems, ve.Problems...)
		} else {
			problems = append(problems, err.Error())
		}
	}
	if len(doc.Instances) == 0 {
		problems = append(problems, "no instances configured")
	}
	if len(problems) > 0 {
		return doc, &fwconfig.ValidationError{Problems: problems}
	}
	return doc, nil
}

// haPair is what the two hosts of a pair have on the HA link.
type haPair struct {
	link       string // the interface
	this, peer string // IPv6 link-local addresses on it
	gateway    string // the management gateway "peer": the other host's address
}

// otherNode is the pair's other node.
func otherNode(node string) string {
	if node == fwconfig.HASecondary {
		return fwconfig.HAPrimary
	}
	return fwconfig.HASecondary
}

// mgmtGateway is the management gateway as entered, "peer" resolved to the
// other host's address ("" until the secondary is added).
func (p haPair) mgmtGateway(gw string) string {
	if gw == fwconfig.HAGatewayPeer {
		return p.gateway
	}
	return gw
}

// pairLinks gives the host its own addresses on the pair's two links
// (peer: it is the secondary, which has the management interface's peer
// addresses), and adds the HA link's path to ha. The HA link's addresses
// are link-local by node (fwconfig.HALinkAddress), never entered.
// firewallID is the primary. All else is the same on both hosts.
func pairLinks(d *data, firewallID uint, peer bool, ha *fwconfig.HA, addf func(string, ...any)) haPair {
	var out haPair
	on := map[uint]bool{}
	for _, in := range d.Instances {
		if in.FirewallID == firewallID && in.IsDefault {
			on[in.ID] = true
		}
	}
	for i := range d.Interfaces {
		ifc := &d.Interfaces[i]
		if !on[ifc.InstanceID] || ifc.HaRole == "" {
			continue
		}
		if ifc.HaRole == models.ClusterLink {
			if out.link == "" {
				this, other := fwconfig.HALinkAddress(ha.Node, 0), fwconfig.HALinkAddress(otherNode(ha.Node), 0)
				// Fields, not a new haPair: the management interface may
				// come first, and its gateway is set already.
				out.link, out.this, out.peer = ifc.Name, this.String(), other.String()
			}
			ifc.Ipv4Mode = fwconfig.ModeStatic
			ifc.Addresses = models.StringList{netip.PrefixFrom(fwconfig.HALinkAddress(ha.Node, 0), fwconfig.HALinkBits).String()}
			continue
		}
		if len(ifc.PeerAddresses) != len(ifc.Addresses) || len(ifc.Addresses) == 0 {
			addf("cluster: interface %s: the secondary needs an address of its own for each address (peer addresses)", ifc.Name)
			continue
		}
		for j, a := range ifc.Addresses {
			pa, err1 := fwconfig.ParseInterfaceAddress(a)
			pb, err2 := fwconfig.ParseInterfaceAddress(ifc.PeerAddresses[j])
			if err1 != nil || err2 != nil || pa.Masked() != pb.Masked() || pa.Addr() == pb.Addr() {
				addf("cluster: interface %s: peer address %s is not another address of %s", ifc.Name, ifc.PeerAddresses[j], a)
			}
		}
		if ifc.HaGateway == fwconfig.HAGatewayPeer && len(ifc.PeerAddresses) > 0 {
			other := ifc.PeerAddresses[0]
			if peer {
				other = ifc.Addresses[0]
			}
			if p, err := fwconfig.ParseInterfaceAddress(other); err == nil {
				out.gateway = p.Addr().String()
			}
		}
		if peer {
			ifc.Addresses = slices.Clone(ifc.PeerAddresses)
		}
	}
	if out.link != "" {
		if u, err := url.Parse(ha.Peer); err == nil {
			ha.PeerLink = (&url.URL{Scheme: "https", Host: net.JoinHostPort(out.peer+"%"+out.link, u.Port())}).String()
		}
	}
	return out
}

// vrfByName is an instance's VRF of that name.
func (d *data) vrfByName(instanceID uint, name string) *models.Vrf {
	for i := range d.Vrfs {
		if v := &d.Vrfs[i]; v.InstanceID == instanceID && v.Name == name {
			return v
		}
	}
	return nil
}

// inVRF reports whether a row's VRF (id, nil for the main table) is vrf
// (nil for the main table).
func inVRF(id *uint, vrf *models.Vrf) bool {
	if vrf == nil {
		return id == nil
	}
	return id != nil && *id == vrf.ID
}

// ifaceInVRF reports whether an interface (link ends included) of the
// instance is in vrf (nil: in none). OSPF and IS-IS interfaces belong to
// the routing of their interface's VRF.
func (d *data) ifaceInVRF(instanceID uint, name string, vrf *models.Vrf) bool {
	for _, ifc := range d.Interfaces {
		if ifc.InstanceID == instanceID && ifc.Name == name {
			if vrf == nil {
				return ifc.Vrf == ""
			}
			return ifc.Vrf == vrf.Name
		}
	}
	return vrf == nil // a link end
}

// bgp returns the BGP of the instance's main table (vrf nil) or a VRF
// when it is enabled, or nil.
func (d *data) bgp(instanceID uint, vrf *models.Vrf) *fwconfig.BGP {
	var cfg *models.BgpConfig
	for i := range d.BgpConfigs {
		if c := &d.BgpConfigs[i]; c.InstanceID == instanceID && inVRF(c.VrfID, vrf) {
			cfg = c
		}
	}
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	b := &fwconfig.BGP{
		Enabled:            true,
		ASN:                cfg.Asn,
		RouterID:           cfg.RouterID,
		Keepalive:          cfg.Keepalive,
		Hold:               cfg.Hold,
		EBGPRequiresPolicy: cfg.EbgpRequiresPolicy,
		LogNeighborChanges: cfg.LogNeighborChanges,
		GracefulRestart:    cfg.GracefulRestart,
		MultipathRelax:     cfg.MultipathRelax,
		MaximumPaths:       cfg.MaximumPaths,
		EVPN:               cfg.Evpn,
		Networks:           slices.Clone([]fwconfig.BGPNetwork(cfg.Networks)),
		Aggregates:         slices.Clone([]fwconfig.BGPAggregate(cfg.Aggregates)),
	}
	for _, r := range []struct {
		on          bool
		family, src string
		routeMap    string
	}{
		{cfg.RedistConnectedV4, "ipv4", fwconfig.RedistConnected, cfg.RedistConnectedV4Map},
		{cfg.RedistStaticV4, "ipv4", fwconfig.RedistStatic, cfg.RedistStaticV4Map},
		{cfg.RedistConnectedV6, "ipv6", fwconfig.RedistConnected, cfg.RedistConnectedV6Map},
		{cfg.RedistStaticV6, "ipv6", fwconfig.RedistStatic, cfg.RedistStaticV6Map},
		{cfg.RedistOspfV4, "ipv4", fwconfig.RedistOSPF, cfg.RedistOspfV4Map},
		{cfg.RedistOspfV6, "ipv6", fwconfig.RedistOSPF, cfg.RedistOspfV6Map},
		{cfg.RedistIsisV4, "ipv4", fwconfig.RedistISIS, cfg.RedistIsisV4Map},
		{cfg.RedistIsisV6, "ipv6", fwconfig.RedistISIS, cfg.RedistIsisV6Map},
	} {
		if r.on {
			b.Redistribute = append(b.Redistribute, fwconfig.BGPRedistribute{Family: r.family, Source: r.src, RouteMap: r.routeMap})
		}
	}
	for _, g := range d.BgpPeerGroups {
		if g.InstanceID == instanceID && inVRF(g.VrfID, vrf) {
			p := g.Peer()
			p.Name = g.Name
			b.PeerGroups = append(b.PeerGroups, p)
		}
	}
	for _, n := range d.BgpNeighbors {
		if n.InstanceID == instanceID && n.Enabled && inVRF(n.VrfID, vrf) {
			p := n.Peer()
			p.Address, p.PeerGroup, p.Interface = n.Address, n.PeerGroup, n.Interface
			b.Neighbors = append(b.Neighbors, p)
		}
	}
	return b
}

// ospf returns the OSPF of a version of the instance's main table (vrf
// nil) or a VRF when it is enabled, or nil.
func (d *data) ospf(instanceID uint, version int, vrf *models.Vrf) *fwconfig.OSPF {
	var cfg *models.OspfConfig
	for i := range d.OspfConfigs {
		if c := &d.OspfConfigs[i]; c.InstanceID == instanceID && c.Version == version && inVRF(c.VrfID, vrf) {
			cfg = c
		}
	}
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	o := &fwconfig.OSPF{
		Enabled:             true,
		RouterID:            cfg.RouterID,
		ReferenceBandwidth:  cfg.ReferenceBandwidth,
		LogAdjacencyChanges: cfg.LogAdjacencyChanges,
		MaximumPaths:        cfg.MaximumPaths,
		DefaultOriginate:    cfg.DefaultOriginate,
		DefaultAlways:       cfg.DefaultAlways,
		Areas:               slices.Clone([]fwconfig.OSPFArea(cfg.Areas)),
		Ranges:              slices.Clone([]fwconfig.OSPFRange(cfg.Ranges)),
		Summaries:           slices.Clone([]fwconfig.OSPFSummary(cfg.Summaries)),
		Networks:            slices.Clone([]fwconfig.OSPFNetwork(cfg.Networks)),
		Redistribute:        slices.Clone([]fwconfig.OSPFRedistribute(cfg.Redistribute)),
	}
	for i := range d.OspfInterfaces {
		if ifc := &d.OspfInterfaces[i]; ifc.InstanceID == instanceID && ifc.Version == version && d.ifaceInVRF(instanceID, ifc.Name, vrf) {
			o.Interfaces = append(o.Interfaces, ifc.Interface())
		}
	}
	return o
}

// isis returns the IS-IS of the instance's main table (vrf nil) or a VRF
// when it is enabled, or nil.
func (d *data) isis(instanceID uint, vrf *models.Vrf) *fwconfig.ISIS {
	var cfg *models.IsisConfig
	for i := range d.IsisConfigs {
		if c := &d.IsisConfigs[i]; c.InstanceID == instanceID && inVRF(c.VrfID, vrf) {
			cfg = c
		}
	}
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	s := &fwconfig.ISIS{
		Enabled:             true,
		NET:                 cfg.Net,
		Level:               cfg.Level,
		MetricStyle:         cfg.MetricStyle,
		LogAdjacencyChanges: cfg.LogAdjacencyChanges,
		IPv6Topology:        cfg.IPv6Topology,
		Overload:            cfg.Overload,
		AreaPassword:        cfg.AreaPassword,
		AreaPasswordType:    cfg.AreaPasswordType,
		DomainPassword:      cfg.DomainPassword,
		DomainPasswordType:  cfg.DomainPasswordType,
		DefaultOriginate:    slices.Clone([]fwconfig.ISISDefault(cfg.DefaultOriginate)),
		Redistribute:        slices.Clone([]fwconfig.ISISRedistribute(cfg.Redistribute)),
	}
	if cfg.NetInterface != "" {
		// The NET follows the interface's IPv4 address; without one, the
		// NET made when it was saved.
		for _, ifc := range d.Interfaces {
			if ifc.InstanceID == instanceID && ifc.Name == cfg.NetInterface {
				if net, ok := fwconfig.ISISNetFromAddresses(cfg.NetArea, ifc.Addresses); ok {
					s.NET = net
				}
			}
		}
	}
	for i := range d.IsisInterfaces {
		if ifc := &d.IsisInterfaces[i]; ifc.InstanceID == instanceID && d.ifaceInVRF(instanceID, ifc.Name, vrf) {
			s.Interfaces = append(s.Interfaces, ifc.Interface())
		}
	}
	return s
}

// routingPolicy adds the instance's routing policy objects, when FRR runs
// (BGP, OSPF or IS-IS): off, they stay out of the document.
func (d *data) routingPolicy(in *fwconfig.Instance, instanceID uint) {
	rp := &in.RoutingPolicy
	for _, l := range d.RoutePrefixLists {
		if l.InstanceID == instanceID {
			rp.PrefixLists = append(rp.PrefixLists, fwconfig.PrefixList{Name: l.Name, Family: l.Family, Description: l.Description, Entries: slices.Clone([]fwconfig.PrefixListEntry(l.Entries))})
		}
	}
	for _, l := range d.RouteAsPathLists {
		if l.InstanceID == instanceID {
			rp.ASPathLists = append(rp.ASPathLists, fwconfig.ASPathList{Name: l.Name, Description: l.Description, Entries: slices.Clone([]fwconfig.ASPathEntry(l.Entries))})
		}
	}
	for _, l := range d.RouteCommunityLists {
		if l.InstanceID == instanceID {
			rp.CommunityLists = append(rp.CommunityLists, fwconfig.CommunityList{Name: l.Name, Kind: l.Kind, Description: l.Description, Entries: slices.Clone([]fwconfig.CommunityEntry(l.Entries))})
		}
	}
	for _, m := range d.RouteMaps {
		if m.InstanceID == instanceID {
			rp.RouteMaps = append(rp.RouteMaps, fwconfig.RouteMap{Name: m.Name, Description: m.Description, Entries: slices.Clone([]fwconfig.RouteMapEntry(m.Entries))})
		}
	}
}

// Certificate is a certificate as the document holds it; iface is the
// name of its interface.
func Certificate(c *models.Certificate, iface string) fwconfig.Certificate {
	if c.Source == fwconfig.CertSourceImport {
		return fwconfig.Certificate{Name: c.Name, Source: c.Source, FullChain: c.FullChain, PrivKey: c.PrivKey}
	}
	return fwconfig.Certificate{
		Name: c.Name, Domains: slices.Clone([]string(c.Domains)), CommonName: c.CommonName, Email: c.Email,
		CA: c.Ca, KeyType: c.KeyType, Challenge: c.Challenge, Interface: iface,
	}
}

// openVPN is an OpenVPN interface's server: its certificate by name, the
// users, and with a required role the groups mapped to it. The
// pushed DNS servers default to the interface's own addresses when the
// instance's DNS answers on it.
func (d *data) openVPN(mi *models.Instance, mif *models.Interface, in *fwconfig.Instance, addf func(string, ...any)) *fwconfig.OpenVPN {
	o := &fwconfig.OpenVPN{
		Mode: mif.OvpnMode, Port: mif.OvpnPort, Listen: mif.OvpnListen, TLSCrypt: mif.OvpnTlsCrypt,
		Routes: slices.Clone([]string(mif.OvpnRoutes)), RedirectGateway: mif.OvpnRedirectGateway,
		DNS: slices.Clone([]string(mif.OvpnDns)), DNSDomain: mif.OvpnDnsDomain, ClientToClient: mif.OvpnClientToClient,
		VPNLogin: d.vpnLogin(mif.OvpnRequireRole, mif.OvpnRoleID, mif.OvpnTwoFactor),
	}
	// The TCP tunnel's addresses stay in the row in another mode.
	if o.Mode == fwconfig.OpenVPNAdaptive {
		o.TCPAddresses = slices.Clone([]string(mif.OvpnTcpAddresses))
	}
	i := slices.IndexFunc(d.Certificates, func(c models.Certificate) bool {
		return mif.OvpnCertificateID != nil && c.ID == *mif.OvpnCertificateID && c.InstanceID == mi.ID
	})
	switch {
	case (i < 0 || !d.Certificates[i].Enabled) && !mif.Enabled:
		// A disabled server isn't run: it may be without one (it is added so).
	case i < 0:
		addf("instance %s: OpenVPN %s: choose a certificate of this virtual firewall", mi.Name, mif.Name)
	case !d.Certificates[i].Enabled:
		addf("instance %s: OpenVPN %s: its certificate %s is disabled", mi.Name, mif.Name, d.Certificates[i].Name)
	default:
		o.Certificate = d.Certificates[i].Name
	}
	if len(o.DNS) == 0 && in.DNS.Enabled && mif.DnsListen {
		for _, a := range mif.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				o.DNS = append(o.DNS, p.Addr().String())
			}
		}
	}
	return o
}

// vpnLogin is who may log in to a VPN server (OpenVPN, IPsec remote
// access), as the agent's check needs it (as web authenticateUser): the
// firewall's users, a local user with their hash, a directory user
// without; Denied without a usable password, or outside a required role
// (all of them when the role is gone). With two-factor login a user's
// TOTP secret, when they have one. With a role, the directory groups
// mapped to it.
func (d *data) vpnLogin(requireRole bool, roleID *uint, twoFactor string) fwconfig.VPNLogin {
	l := fwconfig.VPNLogin{RequireRole: requireRole, TwoFactor: twoFactor}
	members := map[uint]bool{}
	if roleID != nil {
		for _, m := range d.roleMembers {
			if requireRole && m.RoleID == *roleID {
				members[m.UserID] = true
			}
		}
		for _, m := range d.roleMappings {
			if m.RoleID == *roleID && !slices.Contains(l.RoleGroups, m.GroupDn) {
				l.RoleGroups = append(l.RoleGroups, m.GroupDn)
			}
		}
	}
	for _, u := range d.users {
		if !fwconfig.ValidVPNUser(u.Username) {
			continue // a VPN would change the name
		}
		vu := fwconfig.VPNUser{Name: u.Username, LDAP: u.PasswordHash == models.LDAPPassword}
		if requireRole && !members[u.ID] || (!vu.LDAP && !strings.HasPrefix(u.PasswordHash, "$2")) {
			vu.Denied = true
		} else if !vu.LDAP {
			vu.Hash = u.PasswordHash
		}
		if !vu.Denied && twoFactor != fwconfig.VPNTwoFactorOff {
			vu.TOTP = u.TOTPSecret
		}
		l.Users = append(l.Users, vu)
	}
	return l
}

// vpnRoles are the roles the rules match ("role:<name>"), each with its
// members' names and the directory groups mapped to it. A role that no
// longer exists is left out: validation then names the rule.
func (d *data) vpnRoles(doc *fwconfig.Document) []fwconfig.VPNRole {
	var out []fwconfig.VPNRole
	userName := map[uint]string{}
	for _, u := range d.users {
		userName[u.ID] = u.Username
	}
	for i := range doc.Instances {
		for _, ref := range doc.Instances[i].UsedVPNRefs() {
			kind, name, _ := fwconfig.VPNRef(ref)
			if kind != "role" || slices.ContainsFunc(out, func(r fwconfig.VPNRole) bool { return r.Name == name }) {
				continue
			}
			j := slices.IndexFunc(d.Roles, func(r models.Role) bool { return r.Name == name })
			if j < 0 {
				continue
			}
			r := fwconfig.VPNRole{Name: name}
			for _, m := range d.roleMembers {
				if n := userName[m.UserID]; m.RoleID == d.Roles[j].ID && n != "" && fwconfig.ValidVPNUser(n) && !slices.Contains(r.Members, n) {
					r.Members = append(r.Members, n)
				}
			}
			for _, m := range d.roleMappings {
				if m.RoleID == d.Roles[j].ID && !slices.Contains(r.Groups, m.GroupDn) {
					r.Groups = append(r.Groups, m.GroupDn)
				}
			}
			slices.Sort(r.Members)
			out = append(out, r)
		}
	}
	return out
}

// directory is the document's Directory, for its OpenVPN servers: the
// enabled servers in order.
func (d *data) directory() *fwconfig.Directory {
	dir := &fwconfig.Directory{Servers: []fwconfig.LDAPServer{}}
	for i := range d.ldapServers {
		if l := &d.ldapServers[i]; l.Enabled {
			dir.Servers = append(dir.Servers, l.Server())
		}
	}
	return dir
}

// acmeProxy is an instance's ACME proxy, with its enabled policies (names
// expanded, DNS update clients copied in, interfaces by name).
func (d *data) acmeProxy(mi *models.Instance, in *fwconfig.Instance, prefixes func(where string, list []string) []string, addf func(string, ...any)) *fwconfig.ACMEProxy {
	x := &fwconfig.ACMEProxy{Port: mi.AcmeProxyPort, CA: mi.AcmeProxyCa, Email: mi.AcmeProxyEmail, Interfaces: []string{}, Policies: []fwconfig.ACMEProxyPolicy{}}
	for _, ifc := range in.Interfaces {
		if mif, ok := ifaceByName(d.Interfaces, mi.ID, ifc.Name); ok && mif.AcmeProxyServe {
			x.Interfaces = append(x.Interfaces, ifc.Name)
		}
	}
	if id := mi.AcmeProxyCertificateID; id != nil {
		i := slices.IndexFunc(d.Certificates, func(c models.Certificate) bool { return c.ID == *id && c.InstanceID == mi.ID })
		switch {
		case i < 0:
			addf("instance %s: ACME proxy: its certificate is not in this instance", mi.Name)
		case !d.Certificates[i].Enabled:
			addf("instance %s: ACME proxy: its certificate %s is disabled", mi.Name, d.Certificates[i].Name)
		default:
			x.Certificate = d.Certificates[i].Name
		}
	}
	for _, p := range d.AcmeProxyPolicies {
		if p.InstanceID != mi.ID || !p.Enabled {
			continue
		}
		pol := fwconfig.ACMEProxyPolicy{
			Name: p.Name, Domains: slices.Clone([]string(p.Domains)),
			Sources: prefixes("instance "+mi.Name+": ACME proxy policy "+p.Name, p.Sources),
		}
		if p.Challenge == fwconfig.ChallengeHTTP01 {
			i := slices.IndexFunc(d.Interfaces, func(ifc models.Interface) bool {
				return p.InterfaceID != nil && ifc.ID == *p.InterfaceID && ifc.InstanceID == mi.ID
			})
			if i < 0 {
				addf("instance %s: ACME proxy policy %s: its interface is not in this instance", mi.Name, p.Name)
				continue
			}
			pol.Challenge, pol.Interface = fwconfig.ChallengeHTTP01, d.Interfaces[i].Name
		} else {
			i := slices.IndexFunc(d.DyndnsClients, func(dc models.DyndnsClient) bool {
				return p.DyndnsClientID != nil && dc.ID == *p.DyndnsClientID && dc.InstanceID == mi.ID
			})
			if i < 0 {
				addf("instance %s: ACME proxy policy %s: its DNS update client is not in this instance", mi.Name, p.Name)
				continue
			}
			pol.Challenge, pol.DNS01 = fwconfig.ChallengeDNS01, DNS01(&d.DyndnsClients[i])
		}
		x.Policies = append(x.Policies, pol)
	}
	return x
}

// DynDNS is a DNS update client with its records as the document holds
// it; iface is the name of its interface.
func DynDNS(c *models.DyndnsClient, iface string, records []models.DyndnsRecord) fwconfig.DynDNS {
	p := DNS01(c)
	d := fwconfig.DynDNS{
		Name: c.Name, Interface: iface, Provider: c.Provider, Zone: c.Zone,
		ProviderSettings: p.ProviderSettings, Server: p.Server, TSIG: p.TSIG,
		RetryInterval: c.RetryInterval, VerifyInterval: c.VerifyInterval,
		Records: []fwconfig.DynDNSRecord{},
	}
	for _, r := range records {
		d.Records = append(d.Records, fwconfig.DynDNSRecord{Name: r.Name, Type: r.Type, TTL: r.Ttl, Value: r.Value})
	}
	return d
}

// DNS01 is a DNS update client's provider and zone, as a certificate's
// DNS-01 challenge uses them. The client need not be enabled: one that
// only holds the credentials for certificates can be off.
func DNS01(c *models.DyndnsClient) *fwconfig.DNS01 {
	d := &fwconfig.DNS01{Client: c.Name, Provider: c.Provider, Zone: c.Zone}
	if c.Provider == "" || c.Provider == fwconfig.ProviderRFC2136 {
		d.Server = c.Server
		if c.TsigName != "" {
			d.TSIG = &fwconfig.TSIG{Name: c.TsigName, Algorithm: c.TsigAlgorithm, Secret: c.TsigSecret}
		}
	} else {
		d.ProviderSettings = maps.Clone(map[string]string(c.ProviderSettings))
	}
	return d
}

// zoneFor finds the forward zone a FQDN belongs to (longest suffix match)
// and returns the record label relative to it ("@" for the apex).
// RecordName is a record's name relative to its zone, given the $DOMAIN
// row above it ("" for none): www under $DOMAIN lab is www.lab, @ is lab.
func RecordName(domain, name string) string {
	switch {
	case domain == "":
		return name
	case name == "" || name == "@":
		return domain
	default:
		return name + "." + domain
	}
}

// addDNSTemplate adds the DNS template with the given id to dns, with its
// SOA template and DNSSEC policy, once. Returns the template's name, or ""
// if it doesn't exist.
func (d *data) addDNSTemplate(dns *fwconfig.DNSServer, id uint) string {
	var t *models.DnsTemplate
	for i := range d.DnsTemplates {
		if d.DnsTemplates[i].ID == id {
			t = &d.DnsTemplates[i]
		}
	}
	if t == nil {
		return ""
	}
	if dns.ZoneTemplate(t.Name) != nil {
		return t.Name
	}
	zt := fwconfig.DNSZoneTemplate{Name: t.Name, DefaultTTL: t.DefaultTtl, Nameservers: t.Nameservers.Names()}
	for _, s := range d.DnsSoaTemplates {
		if s.ID != t.SoaTemplateID {
			continue
		}
		zt.SOA = s.Name
		if !slices.ContainsFunc(dns.SOATemplates, func(x fwconfig.DNSSOATemplate) bool { return x.Name == s.Name }) {
			dns.SOATemplates = append(dns.SOATemplates, fwconfig.DNSSOATemplate{
				Name: s.Name, MName: s.Mname, RName: s.Rname,
				Refresh: s.Refresh, Retry: s.Retry, Expire: s.Expire, Minimum: s.Minimum,
			})
		}
	}
	for _, k := range d.DnsDnssecPolicies {
		if t.DnssecPolicyID == nil || k.ID != *t.DnssecPolicyID {
			continue
		}
		zt.DNSSECPolicy = k.Name
		if !slices.ContainsFunc(dns.DNSSECPolicies, func(x fwconfig.DNSSECPolicy) bool { return x.Name == k.Name }) {
			dns.DNSSECPolicies = append(dns.DNSSECPolicies, fwconfig.DNSSECPolicy{
				Name:        k.Name,
				KSKLifetime: k.KskLifetime, KSKAlgorithm: k.KskAlgorithm,
				ZSKLifetime: k.ZskLifetime, ZSKAlgorithm: k.ZskAlgorithm,
				PurgeKeys:                k.PurgeKeys,
				SignaturesValidity:       k.SignaturesValidity,
				SignaturesValidityDNSKEY: k.SignaturesValidityDnskey,
				SignaturesRefresh:        k.SignaturesRefresh,
			})
		}
	}
	dns.ZoneTemplates = append(dns.ZoneTemplates, zt)
	return t.Name
}

// addNameserverRecords adds an A or AAAA record for the address of each
// nameserver whose name is in one of zones, unless the zone has it already.
func addNameserverRecords(zones []*fwconfig.DNSZone, nameservers models.DnsNameserverList) {
	for _, ns := range nameservers {
		ip, err := netip.ParseAddr(ns.Address)
		if err != nil {
			continue
		}
		zone, label := zoneFor(zones, ns.Name)
		if zone == nil {
			continue
		}
		r := fwconfig.DNSRecord{Name: label, Type: "A", Value: ip.String()}
		if ip.Is6() {
			r.Type = "AAAA"
		}
		if !slices.ContainsFunc(zone.Records, func(x fwconfig.DNSRecord) bool {
			return strings.EqualFold(x.Name, r.Name) && x.Type == r.Type && x.Value == r.Value
		}) {
			zone.Records = append(zone.Records, r)
		}
	}
}

func zoneFor(zones []*fwconfig.DNSZone, fqdn string) (*fwconfig.DNSZone, string) {
	name := strings.ToLower(strings.TrimSuffix(fqdn, "."))
	sort.SliceStable(zones, func(i, j int) bool { return len(zones[i].Name) > len(zones[j].Name) })
	for _, z := range zones {
		zname := strings.ToLower(strings.TrimSuffix(z.Name, "."))
		if name == zname {
			return z, "@"
		}
		if strings.HasSuffix(name, "."+zname) {
			return z, strings.TrimSuffix(name, "."+zname)
		}
	}
	return nil, ""
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ruleID is a rule's id as its fwconfig.Rule ID (a connection
// mark, 32 bits); an id that does not fit gets no rule counters.
func ruleID(id uint) uint32 {
	if id > math.MaxUint32 {
		return 0
	}
	return uint32(id)
}

// delegatedRA announces with router advertisements the /64 of each
// address relative to a delegated prefix, with SLAAC unless the
// interface turns it off, and serves DHCPv6 in it when the interface
// asks for that: the prefix is not known until the agent gets it, so it
// cannot be an IPAM prefix. The address is the DNS server announced when
// DNS listens on the interface.
func delegatedRA(in *fwconfig.Instance, mi models.Instance, ifaces []models.Interface) {
	for _, ifc := range in.Interfaces {
		mif, _ := ifaceByName(ifaces, mi.ID, ifc.Name)
		slaac := mif.ID == 0 || mif.DelegatedSlaac
		dhcp := mi.DhcpEnabled && mif.DelegatedDhcp
		for _, a := range ifc.Addresses {
			d, err := fwconfig.ParseDelegated(a)
			if err != nil || d.Bits != 64 {
				continue
			}
			i := slices.IndexFunc(in.RA, func(ra fwconfig.RAInterface) bool { return ra.Interface == ifc.Name })
			if i < 0 {
				i = len(in.RA)
				in.RA = append(in.RA, fwconfig.RAInterface{Interface: ifc.Name})
			}
			ra := &in.RA[i]
			pfx := d
			pfx.Host = 0
			if !slices.ContainsFunc(ra.Prefixes, func(p fwconfig.RAPrefix) bool { return p.Prefix == pfx.String() }) {
				ra.Prefixes = append(ra.Prefixes, fwconfig.RAPrefix{Prefix: pfx.String(), Autonomous: slaac})
			}
			var dns []string
			if contains(in.DNS.ListenInterfaces, ifc.Name) {
				dns = []string{a}
				if !contains(ra.RDNSS, a) {
					ra.RDNSS = append(ra.RDNSS, a)
				}
			}
			if mi.DhcpDomainName != "" && !contains(ra.DNSSL, mi.DhcpDomainName) {
				ra.DNSSL = append(ra.DNSSL, mi.DhcpDomainName)
			}
			if !dhcp || slices.ContainsFunc(in.DHCP.Subnets, func(s fwconfig.DHCPSubnet) bool { return s.Prefix == pfx.String() }) {
				continue
			}
			ra.Managed, ra.Other = true, true
			sub := fwconfig.DHCPSubnet{Prefix: pfx.String(), Interface: ifc.Name, DNSServers: dns}
			start, err1 := fwconfig.ParseHostPart(mif.DelegatedRangeStart)
			end, err2 := fwconfig.ParseHostPart(mif.DelegatedRangeEnd)
			if err1 == nil && err2 == nil {
				r := d
				r.Bits, r.Host = 128, start
				sub.RangeStart = r.String()
				r.Host = end
				sub.RangeEnd = r.String()
			}
			in.DHCP.Subnets = append(in.DHCP.Subnets, sub)
		}
	}
}

// ifaceByName finds an instance's interface row by name.
func ifaceByName(ifaces []models.Interface, instanceID uint, name string) (models.Interface, bool) {
	for _, i := range ifaces {
		if i.InstanceID == instanceID && i.Name == name {
			return i, true
		}
	}
	return models.Interface{}, false
}

// resolvePortNames writes the custom port names in a port list ("web, 443")
// as their numbers; numbers, ranges and built-in names are left as they are.
func resolvePortNames(ports string, names map[string]int) string {
	if ports == "" || len(names) == 0 {
		return ports
	}
	parts := strings.Split(ports, ",")
	for i, part := range parts {
		if p, ok := names[strings.ToLower(strings.TrimSpace(part))]; ok {
			parts[i] = strconv.Itoa(p)
		}
	}
	return strings.Join(parts, ",")
}

// haRole is an interface's cluster-role as the document has it.
func haRole(role string) string {
	if role == models.ClusterLink {
		return fwconfig.HARoleLink
	}
	return role
}
