// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	dnsmgr "github.com/abundo/dnsmgr2/dnsmgr"

	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

const netnsPrefix = "fw-"

// managedState records virtual interfaces the agent created in the root
// namespace, so it removes only its own. Non-default instance namespaces
// belong to the agent entirely.
type managedState struct {
	RootVirtual []string `json:"root_virtual"`
}

func (a *Agent) managedFile() string { return filepath.Join(a.cfg.Paths.StateDir, "managed.json") }

// applyLocked makes the system match doc. Caller holds a.mu.
func (a *Agent) applyLocked(ctx context.Context, doc fwconfig.Document) error {
	a.ipsecCerts = map[string]ipsecCertWatch{}
	opt := a.renderOptions(&doc)
	bundle, err := render.Render(doc, opt)
	if err != nil {
		return err
	}
	doc = doc.ResolveDelegated(opt.Delegated)
	exp := doc.Expand()
	a.log.Infof("applying generation %d", doc.Generation)
	a.setEventOverrides(&doc)

	// Preflight: the programs it needs are installed and every ruleset
	// parses, before anything changes.
	if !a.cfg.DryRun {
		if err := checkPrograms(&exp); err != nil {
			return err
		}
	}
	// The rulesets include the IP lists' elements files.
	if err := a.prepareIPLists(&doc); err != nil {
		return err
	}
	// And the VPN user and role sets' (vpnsets.go).
	if err := a.prepareVPNSets(&doc); err != nil {
		return err
	}
	if err := a.checkRulesets(ctx, &exp, bundle); err != nil {
		return err
	}

	changed, err := a.writeBundle(bundle)
	if err != nil {
		return err
	}
	// The NICs take the names the document gives them now (a rename's
	// commit, or its rollback), before anything configures them; the
	// .link files keep the names at boot, from the initramfs too.
	if err := saveNICNames(a.cfg.Paths.StateDir, opt.NICNames); err != nil {
		return err
	}
	if err := a.renameNICs(ctx, opt.NICNames); err != nil {
		return err
	}
	if a.linkChanged(changed) {
		if err := a.updateInitramfs(ctx); err != nil {
			return err
		}
	}

	existing, err := a.listNamespaces(ctx)
	if err != nil {
		return err
	}
	wantNS := map[string]bool{}
	for i := range exp.Instances {
		in := &exp.Instances[i]
		if ns := in.NetnsName(); ns != "" {
			wantNS[ns] = true
			if !slices.Contains(existing, ns) {
				if err := a.do(ctx, ipCmd("", "netns", "add", ns)); err != nil {
					return err
				}
				existing = append(existing, ns)
			}
			// Checked every time: an apply that failed right after
			// creating the namespace leaves lo down.
			links, err := a.links(ctx, ns)
			if err != nil {
				return err
			}
			if lo, ok := links["lo"]; !ok || !lo.up() {
				if err := a.do(ctx, ipCmd(ns, "link", "set", "dev", "lo", "up")); err != nil {
					return err
				}
			}
		}
		if err := atomicWrite(filepath.Join(a.cfg.Paths.InstanceState(in.Name), "netns"), []byte(in.NetnsName()+"\n"), 0o644); err != nil {
			return err
		}
	}

	// Each instance's ruleset is loaded before its interfaces move in or
	// come up, and before forwarding is turned on, so a new namespace
	// (or the host at boot) never forwards or accepts unfiltered. The
	// rules match interfaces by name (iifname), which need not exist
	// yet; only lo is matched by index, and every namespace has it.
	for i := range exp.Instances {
		in := &exp.Instances[i]
		path := a.cfg.Paths.Files(in).Nftables
		if err := a.do(ctx, command{Netns: in.NetnsName(), Name: "nft", Args: []string{"-f", path}}); err != nil {
			return fmt.Errorf("instance %s: %w", in.Name, err)
		}
		// The host's ruleset replaces the boot-time policy (early.go),
		// only once it is loaded: a drop in either table is final.
		if in.Default {
			if err := a.dropEarly(ctx); err != nil {
				return fmt.Errorf("removing the boot-time policy: %w", err)
			}
		}
	}

	// Stop services of instances that are going away before their
	// namespace disappears under them.
	for _, ns := range existing {
		if strings.HasPrefix(ns, netnsPrefix) && !wantNS[ns] {
			name := strings.TrimPrefix(ns, netnsPrefix)
			a.stopServices(ctx, name)
		}
	}

	if err := a.placePhysical(ctx, &exp, existing); err != nil {
		return err
	}
	if err := a.placeLinks(ctx, doc); err != nil {
		return err
	}

	// What fails below is collected, not returned at once: one interface,
	// address or route that fails (a VLAN whose parent is down) must not
	// leave every other one down or without addresses, at boot least of
	// all. The apply still fails, after everything has been tried.
	var soft []error

	var root managedState
	_ = readJSON(a.managedFile(), &root)
	var newRoot []string
	var dhcpWant []dhcpKey
	var dhcp6Want []dhcp6Key
	var ddnsWant []dyndnsItem
	var tbWant []tunnelBrokerItem
	var certsWant []certItem
	var proxiesWant []acmeProxyItem
	var ovpnWant []openvpnItem
	var radiusWant []ipsecRADIUSItem
	var lldpWant []lldpKey
	pktsWant := map[string]string{}
	dnsqWant := map[string]queryLogItem{}

	for i := range exp.Instances {
		in := &exp.Instances[i]
		ns := in.NetnsName()
		files := a.cfg.Paths.Files(in)

		links, err := a.links(ctx, ns)
		if err != nil {
			return err
		}
		// Whether an interface may join or leave a VRF (below).
		vrfs := in.HasVRF() || slices.ContainsFunc(slices.Collect(maps.Values(links)), func(l ipLink) bool { return l.kind() == "vrf" })

		// Shaping that is no longer wanted goes first: an IFB device
		// below must not be removed while traffic is redirected to it.
		qdiscs, err := a.qdiscs(ctx, ns)
		if err != nil {
			return err
		}
		if err := a.doAll(ctx, planUnshape(ns, in.Interfaces, in.Shapers(), links, qdiscs)); err != nil {
			return err
		}

		// Remove stale virtual interfaces: anything non-physical in our
		// own namespaces, and in root only what we created earlier.
		want := map[string]bool{}
		for _, ifc := range in.Interfaces {
			want[ifc.Name] = true
			if ns == "" && ifc.Kind != fwconfig.KindPhysical {
				newRoot = append(newRoot, ifc.Name)
			}
			if _, ingress := shapes(ifc); ingress {
				want[fwconfig.IFBName(ifc.Name)] = true
				if ns == "" {
					newRoot = append(newRoot, fwconfig.IFBName(ifc.Name))
				}
			}
		}
		vrrpDevs := in.VRRPDevices()
		for _, d := range vrrpDevs {
			want[d.Name] = true
			if ns == "" {
				newRoot = append(newRoot, d.Name)
			}
		}
		for _, d := range in.NAT64Devices() {
			want[d.Name] = true
			if ns == "" {
				newRoot = append(newRoot, d.Name)
			}
		}
		if in.HASync != nil {
			want[in.HASync.Name] = true
		}
		for name, l := range links {
			if want[name] || name == "lo" || l.kind() == "" || fallbackDevice(l) {
				continue
			}
			if ns != "" || slices.Contains(root.RootVirtual, name) {
				if err := a.do(ctx, ipCmd(ns, "link", "del", "dev", name)); err != nil {
					return err
				}
			}
		}

		// Created after the stale ones are gone: a renamed VLAN or VXLAN
		// would otherwise clash with its old device (same parent and id).
		if err := a.doAll(ctx, planCreate(ns, in.Interfaces, links)); err != nil {
			return err
		}

		for _, ifc := range in.Interfaces {
			if ifc.Kind == fwconfig.KindWireGuard {
				// Fed on stdin: the AppArmor profile for wg (Ubuntu,
				// Debian) only lets it open files under /etc/wireguard,
				// and pipes are not path-mediated.
				conf := bundle.File(filepath.Join(files.WireGuardDir, ifc.Name+".conf"))
				if conf == nil {
					return fmt.Errorf("instance %s: %s: no rendered WireGuard config", in.Name, ifc.Name)
				}
				// Without the endpoints that are names: resolving them
				// needs the addresses and routes set below, and a failure
				// would stop the apply before them (setNamedEndpoints).
				if err := a.do(ctx, command{Netns: ns, Name: "wg", Args: []string{"syncconf", ifc.Name, "/dev/stdin"}, Stdin: []byte(withoutNamedEndpoints(conf.Content))}); err != nil {
					return err
				}
			}
		}

		// The VRRP devices, on their interfaces (created above).
		if err := a.doAll(ctx, planVRRPCreate(ns, vrrpDevs, links)); err != nil {
			return err
		}

		if links, err = a.links(ctx, ns); err != nil {
			return err
		}
		// The device, then the gate, then up: on an HA pair nothing
		// leaves a traffic interface before the gate holds it, and the
		// devices that just moved here are held from now on.
		if err := a.applyGate(ctx, &exp, in, ns, links); err != nil {
			return err
		}
		soft = append(soft, a.doEach(ctx, planLinkSettings(ns, in.Interfaces, links)))
		// The vxlans' learning, bridge port flags and flood lists, from
		// the state before the bridge membership above: a port that only
		// just joined its bridge gets its flags set.
		fdbs, err := a.vxlanFDBs(ctx, ns, in, links)
		if err != nil {
			return err
		}
		soft = append(soft, a.doEach(ctx, planVXLAN(ns, in, links, fdbs)))
		if vrfs {
			// Joining or leaving a VRF cycles an interface, which takes
			// its IPv6 addresses away: the addresses are planned from
			// what it has now.
			if links, err = a.links(ctx, ns); err != nil {
				return err
			}
		}
		if qdiscs, err = a.qdiscs(ctx, ns); err != nil {
			return err
		}
		redirect, err := a.redirects(ctx, ns, in.Interfaces, qdiscs)
		if err != nil {
			return err
		}
		if a.shaped == nil {
			a.shaped = map[string]string{}
		}
		built := map[string]string{}
		for _, ifc := range in.Interfaces {
			if t, ok := a.shaped[ns+"/"+ifc.Name]; ok {
				built[ifc.Name] = t
			}
		}
		plan := planShape(ns, in.Interfaces, in.Shapers(), links, qdiscs, redirect, built)
		for _, ifc := range in.Interfaces {
			delete(a.shaped, ns+"/"+ifc.Name)
		}
		err = a.doAll(ctx, plan)
		for dev, t := range built {
			if err == nil {
				a.shaped[ns+"/"+dev] = t
			}
		}
		soft = append(soft, err)

		// -e: an interface with IPv6 disabled has no accept_ra key.
		// Conntrack timestamps and accounting give the Connections page start
		// times and packet and byte counts.
		// SYN cookies (the kernel's default, set so it stays that way)
		// answer a SYN flood on the firewall's own listening sockets once
		// their queue is full. A SYN proxy (fwconfig.SynProxy) needs
		// conntrack to find a lone ACK invalid, not take it up mid-stream.
		loose := "1"
		if in.HasSynProxy() {
			loose = "0"
		}
		sysctls := []string{"net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.netfilter.nf_conntrack_timestamp=1", "net.netfilter.nf_conntrack_acct=1",
			"net.ipv4.tcp_syncookies=1", "net.netfilter.nf_conntrack_tcp_loose=" + loose}
		// A policy route whose interface lost its carrier is passed over,
		// to the main table (fwconfig.PolicyRoute).
		policyDevs := in.PolicyRouteDevices()
		for _, ifc := range in.Interfaces {
			ra := "0"
			if ifc.IPv6AcceptRA {
				ra = "2" // accept RAs even though forwarding is on
			}
			name := strings.ReplaceAll(ifc.Name, ".", "/")
			linkdown := "0"
			if policyDevs[ifc.Name] {
				linkdown = "1"
			}
			sysctls = append(sysctls, "net.ipv6.conf."+name+".accept_ra="+ra,
				"net.ipv4.conf."+name+".ignore_routes_with_linkdown="+linkdown, "net.ipv6.conf."+name+".ignore_routes_with_linkdown="+linkdown)
		}
		sysctls = append(sysctls, vrrpSysctls(vrrpDevs)...)
		// The firewall's own services (in the default VRF) answer on a
		// VRF's interfaces (vrf.go).
		sysctls = append(sysctls, vrfSysctls(in)...)
		soft = append(soft, a.do(ctx, command{Netns: ns, Name: "sysctl", Args: append([]string{"-q", "-e", "-w"}, sysctls...)}))
		if err := a.applyNAT64(ctx, in, ns); err != nil {
			return err
		}

		for _, ifc := range in.Interfaces {
			soft = append(soft, a.doEach(ctx, planAddresses(ns, ifc, links[ifc.Name])))
			if ifc.IPv4Mode == fwconfig.ModeDHCP && ifc.Enabled {
				dhcpWant = append(dhcpWant, dhcpKey{instance: in.Name, netns: ns, iface: ifc.Name, noRoute: ifc.DHCPNoDefaultRoute,
					table: in.RouteTable(fwconfig.Route{Interface: ifc.Name})})
			}
			if ifc.LLDP && ifc.Enabled {
				lldpWant = append(lldpWant, lldpKey{instance: in.Name, netns: ns, iface: ifc.Name, descr: ifc.Description})
			}
			if ifc.DHCPv6 && ifc.Enabled {
				dhcp6Want = append(dhcp6Want, dhcp6Key{instance: in.Name, netns: ns, iface: ifc.Name, pd: ifc.DHCPv6PD, pdLen: ifc.DHCPv6PDLength})
			}
		}

		soft = append(soft, a.doEach(ctx, planVRRPDevices(ns, vrrpDevs, links)))
		soft = append(soft, a.applyVRFRules(ctx, in, ns))

		for _, d := range in.DynDNS {
			ddnsWant = append(ddnsWant, dyndnsItem{instance: in.Name, netns: ns, cfg: d})
		}
		for _, ifc := range in.Interfaces {
			if ifc.Kind == fwconfig.Kind6in4 && ifc.Enabled && ifc.Tunnel != nil && ifc.Tunnel.TunnelBroker != nil {
				tbWant = append(tbWant, tunnelBrokerItem{instance: in.Name, netns: ns, iface: ifc.Name, tunnel: *ifc.Tunnel, broker: *ifc.Tunnel.TunnelBroker})
			}
		}
		for _, c := range in.Certificates {
			certsWant = append(certsWant, certItem{instance: in.Name, netns: ns, cfg: c})
		}
		ovpnWant = append(ovpnWant, a.openvpnItems(in, ns, doc.Directory)...)
		radiusWant = append(radiusWant, ipsecRADIUSItems(in, ns, doc.Directory, a.cfg.Paths.CertificateDir)...)
		if x := in.ACMEProxy; x != nil {
			it := acmeProxyItem{instance: in.Name, netns: ns, cfg: *x}
			for _, ifc := range in.Interfaces {
				if slices.Contains(x.Interfaces, ifc.Name) {
					it.addrs = append(it.addrs, ifc.Addresses...)
				}
			}
			proxiesWant = append(proxiesWant, it)
		}
		if logsPackets(in) {
			pktsWant[in.Name] = ns
		}
		if in.DNS.Enabled && in.DNS.QueryLog != nil {
			dnsqWant[in.Name] = queryLogItem{unit: a.cfg.Units.Named(in), filter: *in.DNS.QueryLog}
		}

		// The main table's and the VRFs' (not the NAT64 tables, which
		// are applyNAT64's).
		var routes []ipRoute
		for _, table := range append([]string{""}, in.VRFTables()...) {
			for _, fam := range []string{"-4", "-6"} {
				args := []string{"-j", fam, "route", "show", "proto", RouteProto}
				if table != "" {
					args = append(args, "table", table)
				}
				out, err := a.run.Run(ctx, ns, "ip", args...)
				if err != nil {
					return err
				}
				r, err := parseRoutes(out)
				if err != nil {
					return err
				}
				for i := range r {
					r[i].Table = table
				}
				routes = append(routes, r...)
			}
		}
		soft = append(soft, a.doEach(ctx, planRoutes(ns, slices.Concat(in.KernelRoutes(), in.WireGuardRoutes(), nat64Routes(in), in.HABlackholes()), routes, in.RouteTable)))
		soft = append(soft, a.applyPolicyRoutes(ctx, in, ns))
		soft = append(soft, a.applyStaticNeighbours(ctx, in))
		a.setNamedEndpoints(ctx, in)

	}

	// After every interface: their parent, the HA link, is the host's.
	for i := range exp.Instances {
		soft = append(soft, a.applyHASync(ctx, &exp.Instances[i]))
	}

	a.ha.setMgmt(haMgmtOf(&exp), haOwnLinks(&exp))
	a.ha.setMonitored(monitoredDevices(&exp))
	a.ha.setConfig(doc.HA)
	soft = append(soft, a.ha.applyMgmt(ctx, a.run))
	// Gone with their namespaces below; a host that left its pair opens.
	for _, ns := range a.gate.namespaces() {
		if !wantNS[ns] && ns != "" {
			soft = append(soft, a.gate.remove(ctx, ns, slices.Contains(existing, ns)))
		}
	}

	slices.Sort(newRoot)
	if err := writeJSON(a.managedFile(), managedState{RootVirtual: newRoot}, 0o644); err != nil {
		return err
	}

	a.ddnsWant, a.tbWant, a.dhcpWant, a.dhcp6Want = ddnsWant, tbWant, dhcpWant, dhcp6Want
	a.ddnsApplied = true
	a.reconcileActive()
	a.reconcileDHCPRepl(&exp)
	a.certs.Reconcile(ctx, certsWant)
	a.proxies.Reconcile(proxiesWant)
	a.ovpn.Reconcile(ovpnWant)
	if !a.cfg.DryRun {
		a.ipsecRADIUS.Reconcile(radiusWant)
	}
	a.pkts.Reconcile(pktsWant)
	a.dnsq.Reconcile(dnsqWant)
	a.idsLog.Reconcile(a.idsWant(&exp))
	a.lldp.Reconcile(lldpWant)

	for i := range exp.Instances {
		// One instance's failed service doesn't keep the others' down.
		soft = append(soft, a.applyServices(ctx, &exp.Instances[i], bundle, changed))
	}

	for _, ns := range existing {
		if strings.HasPrefix(ns, netnsPrefix) && !wantNS[ns] {
			// Physical interfaces return to the root namespace when the
			// namespace is deleted; virtual ones are destroyed.
			if err := a.do(ctx, ipCmd("", "netns", "del", ns)); err != nil {
				return err
			}
			name := strings.TrimPrefix(ns, netnsPrefix)
			os.RemoveAll(a.cfg.Paths.InstanceEtc(name))
			if !a.cfg.DryRun {
				files := a.cfg.Paths.Files(&fwconfig.Instance{Name: name})
				os.RemoveAll(files.FRRRun)
				os.RemoveAll(files.FRRState)
			}
		}
	}

	if err := writeJSON(a.appliedFile(), doc, 0o600); err != nil {
		return err
	}
	d := doc
	a.applied = &d
	a.lastApply = time.Now()
	a.integ.setInterval(d.Integrity.RenderedInterval(), d.Integrity.PackageInterval())
	a.reconcileIPLists(&d)
	a.vpnAuth.sessionsChanged()
	a.reconcileDNSBlocklists(&d)
	a.reconcileIDSRuleset(&d)
	a.vendors.reconcile(d.Tasks)
	a.tasks.Reconcile(d.Tasks)
	return errors.Join(soft...)
}

func (a *Agent) checkRulesets(ctx context.Context, exp *fwconfig.Document, b *render.Bundle) error {
	if a.cfg.DryRun {
		a.log.Infof("dry-run: skipping nft -c")
		return nil
	}
	dir, err := os.MkdirTemp(a.cfg.Paths.StateDir, "check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for _, in := range exp.Instances {
		f := b.File(a.cfg.Paths.Files(&in).Nftables)
		path := filepath.Join(dir, in.Name+".nft")
		if err := os.WriteFile(path, []byte(f.Content), 0o600); err != nil {
			return err
		}
		// Checked in the root namespace: nft -c needs no interfaces to
		// exist, and the instance namespace may not exist yet.
		if _, err := a.run.Run(ctx, "", "nft", "-c", "-f", path); err != nil {
			return fmt.Errorf("instance %s: ruleset rejected: %w", in.Name, err)
		}
	}
	return nil
}

// writeBundle writes rendered files that changed and removes files of
// ours that are no longer rendered. Returns the changed paths.
func (a *Agent) writeBundle(b *render.Bundle) (map[string]bool, error) {
	changed := map[string]bool{}
	keep := map[string]bool{}
	for _, f := range b.Files {
		keep[f.Path] = true
		c, err := a.writeFile(f)
		if err != nil {
			return nil, err
		}
		if c {
			changed[f.Path] = true
		}
	}
	a.integ.keepOnly(keep)
	// Our .link files of NIC names no longer kept (an unreadable
	// nic-names.json rendered none: then they stay).
	if _, err := LoadNICNames(a.cfg.Paths.StateDir); err == nil {
		for _, p := range a.removeStaleLinks(keep) {
			changed[p] = true
		}
	}
	// Stale WireGuard configs hold private keys: remove them. In the
	// standard directory, only ours: the sysadmin may keep wg-quick's there.
	matches, _ := filepath.Glob(filepath.Join(a.cfg.Paths.EtcDir, "instances", "*", "wireguard", "*.conf"))
	std, _ := filepath.Glob(filepath.Join(a.cfg.Paths.WireGuardDir, "*.conf"))
	for _, m := range std {
		if c, err := os.ReadFile(m); err == nil && render.Generated(c) {
			matches = append(matches, m)
		}
	}
	for _, m := range matches {
		if !keep[m] && !a.cfg.DryRun {
			os.Remove(m)
		}
	}
	return changed, nil
}

func (a *Agent) writeFile(f render.File) (bool, error) {
	old, err := os.ReadFile(f.Path)
	if err == nil && bytes.Equal(old, []byte(f.Content)) {
		// The same content: the mode is put right too, so the integrity
		// check's mode finding is resolved by an apply as well.
		if st, serr := os.Stat(f.Path); serr == nil && st.Mode().Perm() != f.Mode.Perm() && !a.cfg.DryRun {
			if err := os.Chmod(f.Path, f.Mode); err != nil {
				return false, err
			}
		}
		a.integ.wrote(f, old)
		return false, nil
	}
	if err != nil {
		old = nil
	}
	if a.cfg.DryRun {
		a.log.Infof("dry-run: would write %s (%d bytes)", f.Path, len(f.Content))
		return true, nil
	}
	// The default instance's files replace the distribution's (or the
	// sysadmin's): keep the first one we replace.
	if bak := f.Path + ".portitor-orig"; err == nil && !render.Generated(old) {
		if _, err := os.Lstat(bak); errors.Is(err, os.ErrNotExist) {
			if err := os.Rename(f.Path, bak); err != nil {
				return false, err
			}
			a.log.Infof("kept %s as %s", f.Path, bak)
		}
	}
	if err := atomicWrite(f.Path, []byte(f.Content), f.Mode); err != nil {
		return false, err
	}
	a.integ.wrote(f, old)
	a.log.Infof("wrote %s", f.Path)
	return true, nil
}

func (a *Agent) do(ctx context.Context, c command) error {
	_, err := a.run.RunInput(ctx, c.Netns, c.Stdin, c.Name, c.Args...)
	return err
}

// doEach runs every command, also after one fails, and returns their
// errors joined.
func (a *Agent) doEach(ctx context.Context, cmds []command) error {
	var errs []error
	for _, c := range cmds {
		errs = append(errs, a.do(ctx, c))
	}
	return errors.Join(errs...)
}

func (a *Agent) doAll(ctx context.Context, cmds []command) error {
	for _, c := range cmds {
		if err := a.do(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) listNamespaces(ctx context.Context) ([]string, error) {
	out, err := a.run.Run(ctx, "", "ip", "-j", "netns", "list")
	if err != nil {
		return nil, err
	}
	var list []struct {
		Name string `json:"name"`
	}
	if len(bytes.TrimSpace(out)) > 0 {
		if err := json.Unmarshal(out, &list); err != nil {
			return nil, fmt.Errorf("parse netns list: %w", err)
		}
	}
	var names []string
	for _, n := range list {
		if strings.HasPrefix(n.Name, netnsPrefix) {
			names = append(names, n.Name)
		}
	}
	return names, nil
}

func (a *Agent) links(ctx context.Context, ns string) (map[string]ipLink, error) {
	out, err := a.run.Run(ctx, ns, "ip", "-j", "-d", "addr", "show")
	if err != nil {
		return nil, err
	}
	list, err := parseLinks(out)
	if err != nil {
		return nil, err
	}
	m := make(map[string]ipLink, len(list))
	for _, l := range list {
		m[l.Ifname] = l
	}
	return m, nil
}

// applyHASync keeps a virtual firewall's device on the HA link.
func (a *Agent) applyHASync(ctx context.Context, in *fwconfig.Instance) error {
	if in.HASync == nil {
		return nil
	}
	ns := in.NetnsName()
	links, err := a.links(ctx, ns)
	if err != nil {
		return err
	}
	return a.doEach(ctx, planHASync(ns, in.HASync, links))
}

// planHASync makes the device from the root namespace, where its parent
// is, in the instance's namespace, and addresses it there.
func planHASync(ns string, d *fwconfig.HASync, have map[string]ipLink) []command {
	var cmds []command
	l, ok := have[d.Name]
	if !ok {
		cmds = append(cmds, ipCmd("", "link", "add", "link", d.Parent, "name", d.Name, "netns", ns, "type", "macvlan", "mode", "bridge"))
	}
	if !ok || !l.up() {
		cmds = append(cmds, ipCmd(ns, "link", "set", "dev", d.Name, "up"))
	}
	addr, err := fwconfig.ParseInterfaceAddress(d.Address)
	if err != nil {
		return cmds
	}
	var stale []string
	found := false
	for _, a := range l.AddrInfo {
		// The kernel's own link-local address stays.
		if ip, err := netip.ParseAddr(a.Local); err != nil || (ip.Is6() && ip.IsLinkLocalUnicast() && !fwconfig.IsHALinkAddress(ip)) {
			continue
		}
		if a.Local == addr.Addr().String() && a.Prefixlen == addr.Bits() {
			found = true
		} else {
			stale = append(stale, fmt.Sprintf("%s/%d", a.Local, a.Prefixlen))
		}
	}
	for _, s := range stale {
		cmds = append(cmds, ipCmd(ns, "addr", "del", s, "dev", d.Name))
	}
	if !found {
		cmds = append(cmds, addrAdd(ns, d.Address, d.Name))
	}
	return cmds
}

// applyGate loads the namespace's gate, or removes it on a host that left
// its pair. It needs links as they are after the moves.
func (a *Agent) applyGate(ctx context.Context, exp *fwconfig.Document, in *fwconfig.Instance, ns string, links map[string]ipLink) error {
	if exp.HA == nil {
		return a.gate.remove(ctx, ns, true)
	}
	var devs, down []string
	for _, d := range in.GateDevices() {
		if _, ok := links[d]; ok {
			devs = append(devs, d)
		}
	}
	for _, ifc := range in.Interfaces {
		if !ifc.Enabled {
			down = append(down, ifc.Name)
		}
	}
	if err := a.gate.set(ctx, ns, devs, in.GateCover(), down); err != nil {
		return fmt.Errorf("instance %s: the cluster gate: %w", in.Name, err)
	}
	return nil
}

// placePhysical moves physical interfaces into the namespace of the
// instance that owns them, and returns unowned ones from instance
// namespaces to root.
func (a *Agent) placePhysical(ctx context.Context, exp *fwconfig.Document, namespaces []string) error {
	owner := map[string]string{} // ifname -> netns ("" = root)
	for _, in := range exp.Instances {
		for _, ifc := range in.Interfaces {
			if ifc.Kind == fwconfig.KindPhysical {
				owner[ifc.Name] = in.NetnsName()
			}
		}
	}
	for _, ns := range append([]string{""}, namespaces...) {
		links, err := a.links(ctx, ns)
		if err != nil {
			return err
		}
		for name, l := range links {
			if name == "lo" {
				continue
			}
			// A declared physical interface moves whatever its kind: in a
			// container or VM host it may be a veth. Undeclared ones only
			// go back to root if they are real NICs, never the agent's own
			// virtual interfaces.
			dst, owned := owner[name]
			if !owned {
				if ns == "" || l.kind() != "" {
					continue
				}
				dst = ""
			}
			if dst == ns {
				continue
			}
			target := dst
			if target == "" {
				target = "1" // PID 1's namespace: root
			}
			if err := a.do(ctx, ipCmd(ns, "link", "set", "dev", name, "netns", target)); err != nil {
				return err
			}
		}
	}
	return nil
}

// placeLinks creates veth pairs for Links. A pair is created in the root
// namespace and each end moved to its instance.
func (a *Agent) placeLinks(ctx context.Context, doc fwconfig.Document) error {
	for _, l := range doc.Links {
		inA, inB := doc.Instance(l.A.Instance), doc.Instance(l.B.Instance)
		nsA, nsB := inA.NetnsName(), inB.NetnsName()
		linksA, err := a.links(ctx, nsA)
		if err != nil {
			return err
		}
		linksB, err := a.links(ctx, nsB)
		if err != nil {
			return err
		}
		ea, okA := linksA[l.A.Interface]
		eb, okB := linksB[l.B.Interface]
		if okA && okB && ea.kind() == "veth" && eb.kind() == "veth" {
			continue
		}
		if okA {
			if err := a.do(ctx, ipCmd(nsA, "link", "del", "dev", l.A.Interface)); err != nil {
				return err
			}
		}
		if okB && eb.kind() == "veth" {
			// Deleting one end of a veth deletes the other; ignore errors.
			_, _ = a.run.Run(ctx, nsB, "ip", "link", "del", "dev", l.B.Interface)
		}
		// Create both ends directly in their namespaces.
		args := []string{"link", "add", l.A.Interface}
		if nsA != "" {
			args = append(args, "netns", nsA)
		}
		args = append(args, "type", "veth", "peer", "name", l.B.Interface)
		if nsB != "" {
			args = append(args, "netns", nsB)
		}
		if err := a.do(ctx, ipCmd("", args...)); err != nil {
			return err
		}
	}
	return nil
}

// applyServices runs dnsmgr2 and starts/stops/reloads BIND, the DHCP server (and RAs),
// chrony, snmpd, rsyslog and FRR for an instance. The default instance's run under the distribution's own
// units, from the standard files (render.Paths.Files).
func (a *Agent) applyServices(ctx context.Context, in *fwconfig.Instance, b *render.Bundle, changed map[string]bool) error {
	files := a.cfg.Paths.Files(in)
	state := a.cfg.Paths.InstanceState(in.Name)
	named := a.cfg.Units.Named(in)
	if in.Default {
		if err := a.moveDefaultInstance(ctx, in); err != nil {
			return fmt.Errorf("instance %s: %w", in.Name, err)
		}
	}

	cfg, ok := b.Dnsmgr[in.Name]
	if ok {
		if !a.cfg.DryRun {
			// named's own directories (a virtual firewall's unit mounts
			// them over the standard ones), and dnsmgr2's scratch
			// directory.
			// The default instance's are the distribution's: their
			// owner is left alone if they exist.
			bindDirs := []string{files.BindCache, files.BindZones, files.BindRun}
			for _, d := range bindDirs {
				_, err := os.Stat(d)
				if err := os.MkdirAll(d, 0o750); err != nil {
					return err
				}
				if err != nil || !in.Default {
					a.chownBind(d)
				}
			}
			if err := os.MkdirAll(filepath.Join(state, "tmp"), 0o750); err != nil {
				return err
			}
			// named's include file dnsmgr2 writes on its first sync;
			// make sure it exists before named starts.
			ensureFile(files.NamedInclude, "")
		}
		// And the blocklists' zone files, which named.conf names.
		if err := a.prepareDNSBlocklists(in); err != nil {
			return fmt.Errorf("instance %s: dns blocklists: %w", in.Name, err)
		}
		if err := a.enable(ctx, in, named); err != nil {
			return err
		}
		if err := a.dnsmgrSync(cfg); err != nil {
			return fmt.Errorf("instance %s: dnsmgr2: %w", in.Name, err)
		}
	}

	if in.DNS.Enabled {
		if changed[files.NamedConf] || changed[files.RPZAllow] {
			if err := a.do(ctx, command{Name: "systemctl", Args: []string{"reload-or-restart", named}}); err != nil {
				return err
			}
		}
	} else {
		a.disableService(ctx, in, named, files.NamedConf)
	}

	if in.NTP != nil && !in.Default && !a.cfg.DryRun {
		// portitor-chrony@.service mounts the socket's directory, which
		// chronyd wants owned by its user and closed to others.
		dir := filepath.Dir(files.ChronySocket)
		if err := os.MkdirAll(dir, 0o770); err != nil {
			return err
		}
		_ = os.Chmod(dir, 0o770)
		for _, u := range chronyUsers {
			chownTo(u, dir)
		}
	}

	if in.SNMP != nil && !in.Default && !a.cfg.DryRun {
		// portitor-snmpd@.service mounts the persistent directory (the
		// engine id SNMPv3 managers know it by), which snmpd writes as
		// its user.
		if err := os.MkdirAll(files.SnmpdPersist, 0o700); err != nil {
			return err
		}
		chownTo(snmpdUser, files.SnmpdPersist)
		// The administrator's own settings, which snmpd.conf includes
		// (render.SnmpdIncludeDir); read by snmpd as root, left as found.
		if err := os.MkdirAll(render.SnmpdIncludeDir(files.Snmpd), 0o755); err != nil {
			return err
		}
	}

	if err := a.applyDHCPD(ctx, in, files, changed); err != nil {
		return err
	}
	if err := a.applyIDS(ctx, in, files, changed); err != nil {
		return err
	}
	if err := a.applySuricataApp(ctx, in, files, changed); err != nil {
		return err
	}
	if err := a.applyIPsec(ctx, in, files, changed); err != nil {
		return fmt.Errorf("instance %s: ipsec: %w", in.Name, err)
	}
	// chrony and snmpd are rendered in full (no dnsmgr2).
	// chronyd can't reload its config; snmpd re-reads it on SIGHUP, but as
	// its user, and the file holds secrets (root's alone).
	for _, svc := range []struct {
		unit, conf string
		on         bool
		reload     string
	}{
		{a.cfg.Units.Chrony(in), files.Chrony, in.NTP != nil, "restart"},
		{a.cfg.Units.Snmpd(in), files.Snmpd, in.SNMP != nil, "restart"},
		{a.cfg.Units.Conntrackd(in), files.Conntrackd, in.ConntrackSync != nil, "restart"},
	} {
		if !svc.on {
			a.disableService(ctx, in, svc.unit, svc.conf)
			continue
		}
		if err := a.enable(ctx, in, svc.unit); err != nil {
			return err
		}
		if changed[svc.conf] {
			if err := a.do(ctx, command{Name: "systemctl", Args: []string{svc.reload, svc.unit}}); err != nil {
				return err
			}
		}
	}
	if in.Default {
		// The syslog servers: rsyslog reads its config only when it
		// starts.
		if in.Syslog == nil {
			a.disableService(ctx, in, a.cfg.Units.Rsyslog(), files.Rsyslog)
		} else {
			if err := a.enable(ctx, in, a.cfg.Units.Rsyslog()); err != nil {
				return err
			}
			if changed[files.Rsyslog] {
				if err := a.do(ctx, command{Name: "systemctl", Args: []string{"restart", a.cfg.Units.Rsyslog()}}); err != nil {
					return err
				}
			}
		}
	}
	if in.SNMP == nil {
		// Like a stale frr.conf, a stale snmpd.conf holds secrets (the
		// community, the users' passwords): remove ours.
		if c, err := os.ReadFile(files.Snmpd); err == nil && render.Generated(c) && !a.cfg.DryRun {
			_ = os.Remove(files.Snmpd)
		}
	}
	if err := a.applyOpenVPN(ctx, in, files, changed); err != nil {
		return fmt.Errorf("instance %s: openvpn: %w", in.Name, err)
	}
	return a.applyFRR(ctx, in, changed)
}

// dhcpdUser runs the DHCP servers: portitor-dhcpd@.service drops to it
// (setpriv) with CAP_NET_BIND_SERVICE and CAP_NET_RAW alone.
const dhcpdUser = "portitor-dhcp"

// applyDHCPD starts, reloads (SIGHUP, which keeps the leases) or stops the
// instance's DHCP server, which also sends its router advertisements. It
// is Portitor's own, the default instance's too, so it is always stopped
// when unused; its lease log stays. It opens
// a socket on an interface once it is there and up, so it needs no
// restart when interfaces come up after it.
func (a *Agent) applyDHCPD(ctx context.Context, in *fwconfig.Instance, files render.InstanceFiles, changed map[string]bool) error {
	unit := a.cfg.Units.DHCPD(in)
	if !render.DHCPDRunning(in) {
		a.disable(ctx, unit)
		if !a.cfg.DryRun {
			_ = os.Remove(files.DHCPD)
		}
		return nil
	}
	if !a.cfg.DryRun {
		for _, d := range []string{files.DHCPDState, files.DHCPDRun} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				return err
			}
			chownTo(dhcpdUser, d)
		}
	}
	// A server that starts now reads the new config; one that runs is
	// told to.
	active, _ := a.run.Run(ctx, "", "systemctl", "is-active", unit)
	if strings.TrimSpace(string(active)) != "active" {
		return a.do(ctx, command{Name: "systemctl", Args: []string{"enable", "--now", unit}})
	}
	if changed[files.DHCPD] {
		return a.do(ctx, command{Name: "systemctl", Args: []string{"reload", unit}})
	}
	return nil
}

// applyFRR starts, reloads or stops FRR (BGP, OSPF). It is off unless the
// instance's BGP or OSPF is enabled. A changed daemons file restarts it; a
// changed frr.conf is reloaded (frr-reload.py), which keeps the sessions
// and adjacencies up, or restarted if the reload fails.
func (a *Agent) applyFRR(ctx context.Context, in *fwconfig.Instance, changed map[string]bool) error {
	files := a.cfg.Paths.Files(in)
	unit := a.cfg.Units.FRR(in)
	if !in.FRRRunning() {
		a.disableService(ctx, in, unit, files.FRRConf)
		// Like a stale WireGuard config, a stale frr.conf holds secrets (the
		// neighbours' passwords, OSPF keys): remove ours.
		if c, err := os.ReadFile(files.FRRConf); err == nil && render.Generated(c) && !a.cfg.DryRun {
			_ = os.Remove(files.FRRConf)
		}
		return nil
	}
	if !in.Default && !a.cfg.DryRun {
		// portitor-frr@.service mounts these over its tmpfs; FRR's daemons
		// write them as the frr user. The default instance's are the
		// distribution's.
		for _, d := range []string{files.FRRRun, files.FRRState} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				return err
			}
			chownTo("frr", d)
		}
	}
	if in.Default && !a.cfg.DryRun {
		vtyshReadable(files.FRRVtysh)
	}
	active, _ := a.run.Run(ctx, "", "systemctl", "is-active", unit)
	running := strings.TrimSpace(string(active)) == "active"
	if err := a.enable(ctx, in, unit); err != nil {
		return err
	}
	switch {
	case !running:
		// enable --now started it from the new files.
	case changed[files.FRRDaemons]:
		return a.do(ctx, command{Name: "systemctl", Args: []string{"restart", unit}})
	case changed[files.FRRConf]:
		// The reload needs frr-reload.py (Debian's frr-pythontools); without
		// it, or when it fails, a restart applies the change.
		if err := a.do(ctx, command{Name: "systemctl", Args: []string{"reload", unit}}); err != nil {
			a.log.Infof("instance %s: FRR reload failed, restarting it: %v", in.Name, err)
			return a.do(ctx, command{Name: "systemctl", Args: []string{"restart", unit}})
		}
	}
	return nil
}

// enable enables and starts a unit. The default instance's are the
// distribution's, which a Portitor install may have masked (iso/target.sh).
func (a *Agent) enable(ctx context.Context, in *fwconfig.Instance, unit string) error {
	if in.Default {
		if out, _ := a.run.Run(ctx, "", "systemctl", "is-enabled", unit); strings.HasPrefix(strings.TrimSpace(string(out)), "masked") {
			if err := a.do(ctx, command{Name: "systemctl", Args: []string{"unmask", unit}}); err != nil {
				return err
			}
		}
	}
	return a.do(ctx, command{Name: "systemctl", Args: []string{"enable", "--now", unit}})
}

// disableService stops a service the instance no longer runs. The default
// instance's units are the distribution's: they are left alone unless they
// run from our file, so a sysadmin's own named or FRR keeps running.
func (a *Agent) disableService(ctx context.Context, in *fwconfig.Instance, unit, conf string) {
	if in.Default {
		if c, err := os.ReadFile(conf); err != nil || !render.Generated(c) {
			return
		}
	}
	a.disable(ctx, unit)
}

// moveDefaultInstance moves a default instance that ran like a virtual
// firewall (portitor-*@<name> units, files under etc_dir/instances/<name>,
// before the default instance used the standard places) to the
// distribution's units and directories: its units stop, named's keys and zones move to the standard directories, and dnsmgr2
// starts over so it writes the zones' new paths.
func (a *Agent) moveDefaultInstance(ctx context.Context, in *fwconfig.Instance) error {
	etc := a.cfg.Paths.InstanceEtc(in.Name)
	if _, err := os.Stat(etc); err != nil {
		return nil
	}
	a.log.Infof("instance %s: moving to the standard files and units", in.Name)
	a.stopServices(ctx, in.Name)
	// A unit stopped mid-restart is left failed; it is gone for good.
	for _, u := range a.cfg.Units.All(&fwconfig.Instance{Name: in.Name}) {
		if out, _ := a.run.Run(ctx, "", "systemctl", "is-failed", u); strings.TrimSpace(string(out)) == "failed" {
			_, _ = a.run.Run(ctx, "", "systemctl", "reset-failed", u)
		}
	}
	if a.cfg.DryRun {
		return nil
	}
	old := a.cfg.Paths.Files(&fwconfig.Instance{Name: in.Name})
	cur := a.cfg.Paths.Files(in)
	for _, d := range []struct{ from, to string }{
		{old.BindCache, cur.BindCache},
		{old.BindZones, cur.BindZones},
	} {
		entries, err := os.ReadDir(d.from)
		if err != nil {
			continue
		}
		for _, e := range entries {
			from := filepath.Join(d.from, e.Name())
			to := filepath.Join(d.to, e.Name())
			if _, err := os.Lstat(to); err == nil {
				// A copy of what is there goes, and so does named's
				// trust anchor state, which it keeps itself.
				if strings.HasPrefix(e.Name(), "managed-keys.bind") {
					_ = os.Remove(from)
				} else if x, err := os.ReadFile(from); err == nil {
					if y, err := os.ReadFile(to); err == nil && bytes.Equal(x, y) {
						_ = os.Remove(from)
					}
				}
				continue
			}
			if err := os.Rename(from, to); err != nil {
				return err
			}
		}
		_ = os.Remove(d.from) // if empty
	}
	_ = os.RemoveAll(old.BindRun)
	if err := os.Remove(filepath.Join(a.cfg.Paths.InstanceState(in.Name), "dnsmgr2.sqlite")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.RemoveAll(etc)
}

func (a *Agent) dnsmgrSync(cfg dnsmgr.ConfigRoot) error {
	if a.cfg.DryRun {
		a.log.Infof("dry-run: skipping dnsmgr2 sync (%s)", cfg.ConfigDir)
		return nil
	}
	dm, err := dnsmgr.NewDnsManager(cfg)
	if err != nil {
		return err
	}
	if err := dm.Load(); err != nil {
		return err
	}
	if err := dm.Sync(); err != nil {
		return err
	}
	a.log.Infof("dnsmgr2 sync done (%s)", cfg.ConfigDir)
	return nil
}

// stopServices stops a virtual firewall's portitor-*@<instance> units,
// and its OpenVPN processes' with their drop-ins.
func (a *Agent) stopServices(ctx context.Context, instance string) {
	in := &fwconfig.Instance{Name: instance}
	for _, u := range a.cfg.Units.All(in) {
		a.disable(ctx, u)
	}
	for _, u := range a.listUnits(ctx, a.cfg.Units.OpenVPNPattern(in)) {
		a.disable(ctx, u)
	}
	if a.removeOpenVPNDropIns(in, nil) {
		_, _ = a.run.Run(ctx, "", "systemctl", "daemon-reload")
	}
}

// disable stops a unit if it is enabled or running (or starting). Errors are ignored:
// the unit may simply not exist.
func (a *Agent) disable(ctx context.Context, unit string) {
	enabled, _ := a.run.Run(ctx, "", "systemctl", "is-enabled", unit)
	active, _ := a.run.Run(ctx, "", "systemctl", "is-active", unit)
	// A unit that keeps failing and restarting is "activating".
	if state := strings.TrimSpace(string(active)); strings.TrimSpace(string(enabled)) == "enabled" || state == "active" || state == "activating" || state == "reloading" {
		_, _ = a.run.Run(ctx, "", "systemctl", "disable", "--now", unit)
	}
}

func (a *Agent) chownBind(path string) { chownTo(a.cfg.BindUser, path) }

// chownTo gives path to a user and its group, if the user exists.
func chownTo(name, path string) {
	u, err := user.Lookup(name)
	if err != nil {
		return
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	_ = os.Chown(path, uid, gid)
}

// vtyshReadable lets the frrvty group (the console user's, see
// credential) read vtysh.conf, as Debian's package sets it up: vtysh
// refuses to run without it. frr.conf, with its secrets, stays FRR's.
func vtyshReadable(path string) {
	g, err := user.LookupGroup("frrvty")
	if err != nil {
		return
	}
	gid, _ := strconv.Atoi(g.Gid)
	uid := -1
	if u, err := user.Lookup("frr"); err == nil {
		uid, _ = strconv.Atoi(u.Uid)
	}
	_ = os.Chown(path, uid, gid)
	_ = os.Chmod(path, 0o640)
	// The directory: its group may pass through (Debian's is frr:frr 0750).
	dir := filepath.Dir(path)
	if st, err := os.Stat(dir); err == nil && st.Mode().Perm()&0o001 == 0 {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Gid) != gid {
			_ = os.Chown(dir, -1, gid)
		}
		_ = os.Chmod(dir, st.Mode().Perm()|0o050)
	}
}

func ensureFile(path, content string) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		_ = atomicWrite(path, []byte(content), 0o644)
	}
}
