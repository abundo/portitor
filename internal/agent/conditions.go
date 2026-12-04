// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
	"golang.org/x/sys/unix"
)

// conditionCheck is how often the conditions are looked at; an alarm is
// raised when its condition held at two checks in a row, so a blip (a
// cable moved, a DHCP server restarted) raises nothing.
const conditionCheck = time.Minute

// diskFullPercent: a filesystem used this much raises disk.full.
const diskFullPercent = 90

// condition is one alarm's condition now.
type condition struct {
	kind, instance, key string
	on                  bool
	raise, clear        string
}

// conditionKinds are the kinds conditions sets, each cleared for what is no
// longer checked. The routing kinds are cleared only when nothing runs
// them (clearGoneDownloads): a status that couldn't be read once doesn't
// close them.
var conditionKinds = []string{"link.down", "dhcp-client.no-lease", "disk.full"}

// conditionFacts is what the conditions are made of.
type conditionFacts struct {
	doc *fwconfig.Document
	// up: by instance and interface, whether it has a carrier; missing
	// when it couldn't be read.
	up      map[string]map[string]bool
	leases  []agentapi.Lease
	disks   []agentapi.DiskStatus
	standby bool // an HA standby: its links and leases are its peer's
}

// conditions lists the alarms' conditions, pure.
func conditions(f conditionFacts) []condition {
	var out []condition
	if f.doc != nil && !f.standby {
		bound := map[[3]string]bool{}
		for _, l := range f.leases {
			if l.State == "bound" {
				bound[[3]string{l.Instance, l.Interface, l.Family}] = true
			}
		}
		for _, in := range f.doc.Instances {
			for _, ifc := range in.Interfaces {
				if !ifc.Enabled {
					continue
				}
				if ifc.Kind == fwconfig.KindPhysical || ifc.Kind == fwconfig.KindVLAN {
					if up, ok := f.up[in.Name][ifc.Name]; ok {
						out = append(out, condition{"link.down", in.Name, ifc.Name, !up,
							fmt.Sprintf("Interface %s has no carrier", ifc.Name), fmt.Sprintf("Interface %s is up", ifc.Name)})
					}
				}
				if ifc.IPv4Mode == fwconfig.ModeDHCP {
					out = append(out, condition{"dhcp-client.no-lease", in.Name, ifc.Name, !bound[[3]string{in.Name, ifc.Name, ""}],
						fmt.Sprintf("Interface %s has no DHCP lease", ifc.Name), fmt.Sprintf("Interface %s has a DHCP lease", ifc.Name)})
				}
			}
		}
	}
	for _, d := range f.disks {
		if d.Total == 0 {
			continue
		}
		used := 100 - d.Free*100/d.Total
		out = append(out, condition{"disk.full", "", d.Mount, used >= diskFullPercent,
			fmt.Sprintf("Filesystem %s is %d%% full", d.Mount, used), fmt.Sprintf("Filesystem %s is %d%% full", d.Mount, used)})
	}
	// An instance's alarms are the firewall's for the default instance.
	if f.doc != nil {
		for i := range out {
			if in := f.doc.Instance(out[i].instance); in != nil && in.Default {
				out[i].instance = ""
			}
		}
	}
	return out
}

// conditionLoop sets the conditions' alarms every conditionCheck.
func (a *Agent) conditionLoop(ctx context.Context) {
	was := map[string]bool{} // on at the previous check
	ospfFull := map[[4]string]bool{}
	t := time.NewTicker(conditionCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.mu.Lock()
		var doc *fwconfig.Document
		if a.applied != nil {
			d := a.applied.Expand()
			doc = &d
		}
		a.mu.Unlock()
		f := conditionFacts{doc: doc, leases: a.dhcp.Leases(), disks: hostStatus().Disks, standby: a.ha.isStandby()}
		if doc != nil && !a.cfg.DryRun {
			f.up = linkCarriers(doc)
		}
		cs := conditions(f)
		if doc != nil && !f.standby && !a.cfg.DryRun {
			cs = append(cs, a.routingNow(ctx, doc, ospfFull)...)
		}
		seen := map[string]bool{}
		now := map[string]bool{}
		for _, c := range cs {
			k := c.kind + "\x00" + c.instance + "\x00" + c.key
			seen[k] = true
			now[k] = c.on
			a.events.Set(c.on && was[k], c.kind, c.instance, c.key, c.raise, c.clear, nil)
		}
		was = now
		for _, kind := range conditionKinds {
			a.events.ClearGone(kind, func(instance, key string) bool { return seen[kind+"\x00"+instance+"\x00"+key] })
		}
		if doc != nil {
			a.clearGoneDownloads(doc)
		}
	}
}

// linkCarriers reads whether each instance's interfaces have a carrier.
func linkCarriers(doc *fwconfig.Document) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, in := range doc.Instances {
		h, err := netlinkHandle(in.NetnsName())
		if err != nil {
			continue
		}
		links, err := h.LinkList()
		h.Close()
		if err != nil {
			continue
		}
		m := map[string]bool{}
		for _, l := range links {
			m[l.Attrs().Name] = l.Attrs().RawFlags&unix.IFF_LOWER_UP != 0
		}
		out[in.Name] = m
	}
	return out
}

// clearGoneDownloads clears the download alarms of what doc no longer has.
func (a *Agent) clearGoneDownloads(doc *fwconfig.Document) {
	lists, blocklists := map[string]bool{}, map[[2]string]bool{}
	for _, l := range doc.IPLists {
		lists[l.Name] = true
	}
	for _, in := range doc.Instances {
		for _, b := range in.DNS.Blocklists {
			blocklists[[2]string{a.eventInstance(in.Name), b.Name}] = true
		}
	}
	a.events.ClearGone("iplist.failed", func(_, key string) bool { return lists[key] })
	a.events.ClearGone("dnsblocklist.failed", func(instance, key string) bool { return blocklists[[2]string{instance, key}] })
	a.events.ClearGone("ids-ruleset.failed", func(string, string) bool { return doc.IDSRuleset != nil })
	frr, ipsec := false, false
	for i := range doc.Instances {
		in := &doc.Instances[i]
		frr = frr || in.FRRRunning()
		for _, ifc := range in.Interfaces {
			ipsec = ipsec || ifc.Kind == fwconfig.KindIPsec
		}
	}
	a.events.ClearGone("bgp.down", func(string, string) bool { return frr })
	a.events.ClearGone("ospf.down", func(string, string) bool { return frr })
	a.events.ClearGone("ipsec.down", func(string, string) bool { return ipsec })
}

// routingFacts is the routing protocols' and IPsec's state now.
type routingFacts struct {
	doc   *fwconfig.Document
	bgp   *agentapi.BGPResponse
	ospf  *agentapi.OSPFResponse
	ipsec *agentapi.IPsecResponse
	// ospfFull are the OSPF neighbours seen Full, by instance, vrf,
	// version and router id: one that isn't any more is lost. Kept by
	// the loop; routingConditions adds to it.
	ospfFull map[[4]string]bool
}

// routingConditions lists the BGP sessions', OSPF neighbours' and
// always-on IPsec tunnels' conditions.
func routingConditions(f routingFacts) []condition {
	var out []condition
	where := func(vrf string) string {
		if vrf == "" {
			return ""
		}
		return " (VRF " + vrf + ")"
	}
	if f.bgp != nil {
		for _, in := range f.bgp.Instances {
			for _, p := range in.Peers {
				if strings.HasPrefix(p.State, "Idle (Admin)") {
					continue
				}
				out = append(out, condition{"bgp.down", in.Instance, vrfKey(in.VRF, p.Address), p.State != "Established",
					fmt.Sprintf("BGP session with %s%s is %s", p.Address, where(in.VRF), p.State),
					fmt.Sprintf("BGP session with %s%s is established", p.Address, where(in.VRF))})
			}
		}
	}
	if f.ospf != nil {
		for _, in := range f.ospf.Instances {
			for v, st := range map[string]*agentapi.OSPFState{"2": in.V2, "3": in.V3} {
				if st == nil || st.Error != "" {
					continue
				}
				full := map[string]bool{}
				for _, n := range st.Neighbors {
					if strings.HasPrefix(n.State, "Full") {
						full[n.RouterID] = true
						f.ospfFull[[4]string{in.Instance, in.VRF, v, n.RouterID}] = true
					}
				}
				for k := range f.ospfFull {
					if k[0] != in.Instance || k[1] != in.VRF || k[2] != v {
						continue
					}
					out = append(out, condition{"ospf.down", in.Instance, vrfKey(in.VRF, "v"+v+" "+k[3]), !full[k[3]],
						fmt.Sprintf("OSPFv%s neighbour %s%s is lost", v, k[3], where(in.VRF)),
						fmt.Sprintf("OSPFv%s neighbour %s%s is full again", v, k[3], where(in.VRF))})
				}
			}
		}
	}
	if f.ipsec != nil && f.doc != nil {
		up := map[[2]string]bool{}
		for _, in := range f.ipsec.Instances {
			for _, sa := range in.SAs {
				if sa.State == "ESTABLISHED" {
					up[[2]string{in.Instance, sa.Interface}] = true
				}
			}
		}
		read := map[string]bool{}
		for _, in := range f.ipsec.Instances {
			read[in.Instance] = in.Error == ""
		}
		for _, in := range f.doc.Instances {
			for _, ifc := range in.Interfaces {
				if ifc.Kind != fwconfig.KindIPsec || !ifc.Enabled || ifc.IPsec == nil || !read[in.Name] ||
					ifc.IPsec.Mode != fwconfig.IPsecSiteToSite || ifc.IPsec.Peer.Start != fwconfig.IPsecStartAlways {
					continue
				}
				out = append(out, condition{"ipsec.down", in.Name, ifc.Name, !up[[2]string{in.Name, ifc.Name}],
					fmt.Sprintf("IPsec tunnel %s is down", ifc.Name), fmt.Sprintf("IPsec tunnel %s is up", ifc.Name)})
			}
		}
	}
	return out
}

// vrfKey is an alarm's key in a VRF: "<vrf>/<key>".
func vrfKey(vrf, key string) string {
	if vrf == "" {
		return key
	}
	return vrf + "/" + key
}

// routingNow asks FRR and charon, when the document runs them, for the
// routing conditions; the default instance's as the firewall's.
func (a *Agent) routingNow(ctx context.Context, doc *fwconfig.Document, ospfFull map[[4]string]bool) []condition {
	f := routingFacts{doc: doc, ospfFull: ospfFull}
	frr, ipsec := false, false
	for i := range doc.Instances {
		in := &doc.Instances[i]
		frr = frr || in.FRRRunning()
		for _, ifc := range in.Interfaces {
			ipsec = ipsec || ifc.Kind == fwconfig.KindIPsec
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if frr {
		f.bgp, f.ospf = a.BGP(ctx), a.OSPF(ctx)
	}
	if ipsec {
		f.ipsec = a.IPsec(ctx)
	}
	out := routingConditions(f)
	for i := range out {
		if in := doc.Instance(out[i].instance); in != nil && in.Default {
			out[i].instance = ""
		}
	}
	return out
}
