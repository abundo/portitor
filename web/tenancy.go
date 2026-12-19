// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/builder"
	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
	"github.com/abundo/portitor/models"
)

// Per-instance deploy. A global admin deploys the whole candidate. An
// instance admin deploys their instances from the candidate and everything
// else (other instances, links, IP lists, tasks) as the firewall runs it,
// so they never push another tenant's unfinished changes. "As the firewall
// runs it" is the live deployment's document, kept unredacted next to the
// snapshots (<data dir>/deployed/<commit>-<firewall id>.json, 0600, like the
// other files).

// docPath is where a commit keeps a firewall's document. A commit from
// before firewalls kept it at legacyDocPath, as the first firewall's.
func docPath(dir string, commit int64, firewallID uint) string {
	return filepath.Join(dir, fmt.Sprintf("%d-%d.json", commit, firewallID))
}

func legacyDocPath(dir string, commit int64) string {
	return filepath.Join(dir, strconv.FormatInt(commit, 10)+".json")
}

// keepDocument stores the document a commit applied to a firewall.
func (s *Server) keepDocument(doc *fwconfig.Document, commit int64, firewallID uint) error {
	dir, err := s.snapshotDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	path := docPath(dir, commit, firewallID)
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// errNoLiveDocument: nothing deployed to build on.
var errNoLiveDocument = bad("a global admin has to deploy the whole configuration once before a virtual firewall admin can deploy")

// liveDocument is the document the firewall runs. Deployments from before
// documents were kept fall back to their commit's snapshot.
func (s *Server) liveDocument(firewallID uint) (*fwconfig.Document, error) {
	live, err := s.liveDeployment(firewallID)
	if err != nil {
		return nil, err
	}
	if live == nil {
		return nil, errNoLiveDocument
	}
	dir, err := s.snapshotDir()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(docPath(dir, live.CommitID, firewallID))
	if errors.Is(err, os.ErrNotExist) {
		b, err = os.ReadFile(legacyDocPath(dir, live.CommitID))
	}
	if err == nil {
		var doc fwconfig.Document
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, err
		}
		return &doc, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return nil, errNoLiveDocument
}

// mergeInstances is live with the instances of part in place of those of
// the same name; new ones go last. The VPN roles are part's, and live's
// that part doesn't have.
func mergeInstances(live, part *fwconfig.Document) *fwconfig.Document {
	doc := *live
	doc.Instances = make([]fwconfig.Instance, 0, len(live.Instances)+len(part.Instances))
	done := map[string]bool{}
	for _, in := range live.Instances {
		if i := slices.IndexFunc(part.Instances, func(p fwconfig.Instance) bool { return p.Name == in.Name }); i >= 0 {
			in = part.Instances[i]
			done[in.Name] = true
		}
		doc.Instances = append(doc.Instances, in)
	}
	for _, in := range part.Instances {
		if !done[in.Name] {
			doc.Instances = append(doc.Instances, in)
		}
	}
	// The roles the rules match: part's as they are now, the others' as
	// they were deployed.
	doc.VPNRoles = slices.Clone(part.VPNRoles)
	for _, r := range live.VPNRoles {
		if !slices.ContainsFunc(doc.VPNRoles, func(x fwconfig.VPNRole) bool { return x.Name == r.Name }) {
			doc.VPNRoles = append(doc.VPNRoles, r)
		}
	}
	return &doc
}

// deployScope is the set of instances the user deploys: nil (everything)
// for a global admin, otherwise the instances they are admin of.
func (s *Server) deployScope(a *access) (map[string]bool, error) {
	if a.isAdmin() {
		return nil, nil
	}
	return a.writableNames(), nil
}

// previewScope is deployScope, or for a user who deploys nothing the
// instances they read (a viewer previews what a deploy would do).
func (s *Server) previewScope(a *access) (map[string]bool, error) {
	if a.readsAll() && len(a.writableNames()) == 0 {
		return nil, nil
	}
	only, err := s.deployScope(a)
	if err != nil || only == nil || len(only) > 0 {
		return only, err
	}
	return a.readableNames(), nil
}

func sortedNames(set map[string]bool) models.StringList {
	out := models.StringList{}
	for n := range set {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// chosenScope is the scope of a deploy (or, with preview, a preview) of
// the named instances; none named is the default scope (deployScope,
// previewScope). Each must be one the user may deploy (or read).
func (s *Server) chosenScope(a *access, names []string, preview bool) (map[string]bool, error) {
	if len(names) == 0 {
		if preview {
			return s.previewScope(a)
		}
		return s.deployScope(a)
	}
	out := map[string]bool{}
	for _, n := range names {
		in, err := s.instanceNamed(context.Background(), n)
		if err != nil {
			return nil, err
		}
		if in == nil {
			return nil, bad("no such virtual firewall: " + n)
		}
		if !a.canWrite(in.ID) && !(preview && a.canRead(in.ID)) {
			return nil, bad("you can't deploy virtual firewall " + n)
		}
		out[n] = true
	}
	return out, nil
}

// mayFinish tells whether the user may confirm or roll back dep: a global
// admin any, an instance admin one that deployed only their instances.
func (s *Server) mayFinish(a *access, dep *models.Deployment) bool {
	if a.isAdmin() {
		return true
	}
	if dep == nil || len(dep.Instances) == 0 {
		return false
	}
	mine, err := s.deployScope(a)
	if err != nil {
		return false
	}
	for _, n := range dep.Instances {
		if !mine[n] {
			return false
		}
	}
	return true
}

// instanceChanges tells whether the named instances differ between the
// candidate and the live document, and how many problems they have.
func (s *Server) instanceChanges(in builder.Input, names map[string]bool) (changed bool, problems int, err error) {
	part, err := builder.BuildInstances(in, 0, names)
	var ve *fwconfig.ValidationError
	if errors.As(err, &ve) {
		problems = len(ve.Problems)
	} else if err != nil {
		return false, 0, err
	}
	on, err := s.instancesOn()
	if err != nil {
		return false, 0, err
	}
	for fwID, ins := range on {
		var live *fwconfig.Document
		for name := range names {
			if !ins[name] {
				continue
			}
			if live == nil {
				if live, err = s.liveDocument(fwID); err != nil {
					return true, problems, nil
				}
			}
			a, b := live.Instance(name), part.Instance(name)
			if (a == nil) != (b == nil) {
				return true, problems, nil
			}
			if a == nil {
				continue
			}
			ja, _ := json.Marshal(a)
			jb, _ := json.Marshal(b)
			if string(ja) != string(jb) {
				return true, problems, nil
			}
		}
	}
	return problems > 0, problems, nil
}

// filterFiles keeps the rendered files of the named instances.
func filterFiles(files []render.File, names map[string]bool) []render.File {
	out := []render.File{}
	for _, f := range files {
		for n := range names {
			if strings.Contains(f.Path, "/instances/"+n+"/") {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// ----- the agent's status, one tenant's share -----

func filterStatus(st *agentapi.Status, names map[string]bool) {
	st.Instances = slices.DeleteFunc(st.Instances, func(i agentapi.InstanceStatus) bool { return !names[i.Name] })
	st.DHCPLeases = slices.DeleteFunc(st.DHCPLeases, func(l agentapi.Lease) bool { return !names[l.Instance] })
	st.DynDNS = slices.DeleteFunc(st.DynDNS, func(d agentapi.DynDNSStatus) bool { return !names[d.Instance] })
	st.TunnelBroker = slices.DeleteFunc(st.TunnelBroker, func(t agentapi.TunnelBrokerStatus) bool { return !names[t.Instance] })
	st.Certificates = slices.DeleteFunc(st.Certificates, func(c agentapi.CertificateStatus) bool { return !names[c.Instance] })
	st.ACMEProxy = slices.DeleteFunc(st.ACMEProxy, func(p agentapi.ACMEProxyStatus) bool { return !names[p.Instance] })
	st.DNSBlocklists = slices.DeleteFunc(st.DNSBlocklists, func(b agentapi.DNSBlocklistStatus) bool { return !names[b.Instance] })
	st.NICs = []agentapi.NICStatus{}
	st.AntiLockout = nil
	st.LastError = ""
}

func filterLeases(l *agentapi.LeasesResponse, names map[string]bool) {
	l.Client = slices.DeleteFunc(l.Client, func(x agentapi.Lease) bool { return !names[x.Instance] })
	for k := range l.Server {
		if !names[k] {
			delete(l.Server, k)
		}
	}
}

func filterRoutes(t *agentapi.RoutingTableResponse, names map[string]bool) {
	t.Routes = slices.DeleteFunc(t.Routes, func(r agentapi.RouteEntry) bool { return !names[r.Instance] })
}

func filterOSPF(o *agentapi.OSPFResponse, names map[string]bool) {
	o.Instances = slices.DeleteFunc(o.Instances, func(x agentapi.OSPFInstance) bool { return !names[x.Instance] })
}

func filterISIS(o *agentapi.ISISResponse, names map[string]bool) {
	o.Instances = slices.DeleteFunc(o.Instances, func(x agentapi.ISISInstance) bool { return !names[x.Instance] })
}

func filterVRRP(v *agentapi.VRRPResponse, names map[string]bool) {
	v.Instances = slices.DeleteFunc(v.Instances, func(x agentapi.VRRPInstance) bool { return !names[x.Instance] })
}

func filterBFD(b *agentapi.BFDResponse, names map[string]bool) {
	b.Instances = slices.DeleteFunc(b.Instances, func(x agentapi.BFDInstance) bool { return !names[x.Instance] })
}

func filterNTP(n *agentapi.NTPResponse, names map[string]bool) {
	n.Instances = slices.DeleteFunc(n.Instances, func(x agentapi.NTPInstance) bool { return !names[x.Instance] })
}

func filterNAT64(n *agentapi.NAT64Response, names map[string]bool) {
	n.Instances = slices.DeleteFunc(n.Instances, func(x agentapi.NAT64Instance) bool { return !names[x.Instance] })
}

func filterBGP(b *agentapi.BGPResponse, names map[string]bool) {
	b.Instances = slices.DeleteFunc(b.Instances, func(x agentapi.BGPInstance) bool { return !names[x.Instance] })
}

func filterNeighbours(n *agentapi.NeighboursResponse, names map[string]bool) {
	n.IP = slices.DeleteFunc(n.IP, func(x agentapi.IPNeighbour) bool { return !names[x.Instance] })
	n.LLDP = slices.DeleteFunc(n.LLDP, func(x agentapi.LLDPNeighbour) bool { return !names[x.Instance] })
	n.LLDPPorts = slices.DeleteFunc(n.LLDPPorts, func(x agentapi.LLDPPort) bool { return !names[x.Instance] })
}

func (s *Server) filterRuleCounters(rc *agentapi.RuleCountersResponse, ids []uint, names map[string]bool) error {
	v, err := s.view(context.Background())
	if err != nil {
		return err
	}
	keep := map[uint32]bool{}
	for _, r := range v.Rules {
		if slices.Contains(ids, r.InstanceID) {
			keep[uint32(r.ID)] = true
		}
	}
	for id := range rc.Rules {
		if !keep[id] {
			delete(rc.Rules, id)
		}
	}
	keepNAT := map[uint32]bool{}
	for _, r := range v.NatRules {
		if slices.Contains(ids, r.InstanceID) {
			keepNAT[uint32(r.ID)] = true
		}
	}
	for id := range rc.NAT {
		if !keepNAT[id] {
			delete(rc.NAT, id)
		}
	}
	for k := range rc.Drops {
		if !names[k] {
			delete(rc.Drops, k)
		}
	}
	return nil
}

func filterIDSAlerts(l *agentapi.IDSAlertsResponse, names map[string]bool) {
	l.Entries = slices.DeleteFunc(l.Entries, func(e agentapi.IDSAlert) bool { return !names[e.Instance] })
}

func filterDNSQueryLog(l *agentapi.DNSQueryLogResponse, names map[string]bool) {
	l.Entries = slices.DeleteFunc(l.Entries, func(e agentapi.DNSQueryEntry) bool { return !names[e.Instance] })
}

func filterPacketLog(l *agentapi.PacketLogResponse, names map[string]bool) {
	l.Entries = slices.DeleteFunc(l.Entries, func(e agentapi.PacketLogEntry) bool { return !names[e.Instance] })
}

// filterDeployments keeps a tenant's share of the history: whole deploys
// (their log could tell of other instances, so it goes) and deploys of
// instances they read.
func filterDeployments(deps []models.Deployment, names map[string]bool) []models.Deployment {
	out := []models.Deployment{}
	for _, d := range deps {
		if len(d.Instances) == 0 {
			d.Log = ""
			out = append(out, d)
			continue
		}
		if slices.ContainsFunc(d.Instances, func(n string) bool { return names[n] }) {
			if !slices.ContainsFunc(d.Instances, func(n string) bool { return !names[n] }) {
				out = append(out, d)
				continue
			}
			d.Log = ""
			out = append(out, d)
		}
	}
	return out
}

// tenantTreeCheck refuses what an instance admin may not change in their
// virtual firewalls (write) from before to after, beyond the paths
// treeAccess refuses: physical NICs belong to the host, so only a global
// admin adds, renames or removes one; and an OpenVPN server lets in the
// virtual firewall's role, not every user of the firewall.
func tenantTreeCheck(before, after *datastore.Tree, write map[string]bool) error {
	for name := range write {
		b, a := before.Root.Entry("virtual-firewall", []string{name}), after.Root.Entry("virtual-firewall", []string{name})
		if a == nil {
			continue
		}
		physical := func(in *datastore.Node) []string {
			var out []string
			if in == nil {
				return out
			}
			for _, i := range in.Lists["interface"] {
				if i.Leaf("type") == fwconfig.KindPhysical {
					out = append(out, i.Leaf("name"))
				}
			}
			return out
		}
		if pb, pa := physical(b), physical(a); !slices.Equal(pb, pa) {
			return bad(fmt.Sprintf("virtual firewall %s: only a global admin adds, renames or removes a physical interface", name))
		}
		for _, i := range a.Lists["interface"] {
			if i.Leaf("type") != fwconfig.KindOpenVPN {
				continue
			}
			var old *datastore.Node
			if b != nil {
				old = b.Entry("interface", i.Keys())
			}
			role := func(in, i *datastore.Node) string {
				if in == nil || i == nil {
					return ""
				}
				return vpnRole(in, i.Leaf("name"))
			}
			if old != nil && role(b, old) == role(a, i) {
				continue
			}
			if r := role(a, i); r != instanceRoleName(name) {
				return bad(fmt.Sprintf("virtual firewall %s: OpenVPN %s: its role is the virtual firewall's, %s", name, i.Leaf("name"), instanceRoleName(name)))
			}
		}
	}
	return nil
}

// vpnRole is the role of the OpenVPN server of the interface ifname of in
// (vpn openvpn <ifname> role).
func vpnRole(in *datastore.Node, ifname string) string {
	if o := in.EntryAt("vpn/openvpn", []string{ifname}); o != nil {
		return o.Leaf("role")
	}
	return ""
}
