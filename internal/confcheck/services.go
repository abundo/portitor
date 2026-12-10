// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/fwconfig"
)

// The services of a virtual firewall: DNS (templates, blocklists, DNS
// update clients), the ACME proxy, SNMP and BFD. What a service's own
// fields must be is fwconfig.Validate's at the build (a save's warnings);
// here the GUI's normalizing, and what takes several rows.

func init() {
	for _, at := range []string{"/virtual-firewall", ""} {
		register(at+"/dns-server/soa-template", hook{normalize: normalizeSOA, check: func(c *Ctx, e *datastore.Node) []error {
			return append(checkDNSScope(c, e), checkSOA(e)...)
		}})
		register(at+"/dns-server/template", hook{check: checkDNSTemplate})
	}
	register("/virtual-firewall/dns-server/blocklist", hook{check: checkBlocklist})
	register("/virtual-firewall/dns-update", hook{normalize: normalizeDynDNS, check: checkDynDNS})
	register("/virtual-firewall/dns-update/record", hook{normalize: normalizeDynDNSRecord, check: checkDynDNSRecord})
	register("/virtual-firewall/certificates/acme/policy", hook{normalize: normalizeProxyPolicy, check: checkProxyPolicy})
	register("/virtual-firewall/snmp/user", hook{normalize: normalizeSNMPUser, check: checkSNMPUser})
	register("/virtual-firewall/routing/bfd/interface", hook{check: checkBFDInterface})
}

// checkServices of an instance: what its switches need (instance hook,
// called from checkInstance).
func checkInstanceServices(c *Ctx, in *datastore.Node) []error {
	var errs []error
	for _, n := range in.LeafListAt("dns-server/blocklist-allow") {
		if !fwconfig.ValidDomain(n) {
			errs = append(errs, fail("dns-server blocklist-allow: %q is not a domain", n))
		}
	}
	if len(in.ListAt("dns-server/blocklist")) > fwconfig.MaxBlocklists {
		errs = append(errs, fail("dns-server blocklist: at most %d in a virtual firewall", fwconfig.MaxBlocklists))
	}
	if ca := in.LeafAt("certificates/acme/proxy/ca"); ca != "" {
		if _, err := fwconfig.ACMEDirectory(ca); err != nil {
			errs = append(errs, fail("certificates acme proxy ca: %v", err))
		}
	}
	if on(in, "certificates/acme/proxy/enabled") && !anyOn(in, "certificates/acme/policy") {
		errs = append(errs, fail("certificates acme proxy enabled: add a policy first"))
	}
	if cm := in.LeafAt("snmp/community"); cm != "" {
		if e := fwconfig.CheckSNMPCommunity(cm); e != "" {
			errs = append(errs, fail("snmp community: %s", e))
		}
	}
	for _, l := range []string{"location", "contact"} {
		if !fwconfig.CheckSNMPText(in.LeafAt("snmp/" + l)) {
			errs = append(errs, fail("snmp %s: one line of at most 255 characters", l))
		}
	}
	if on(in, "snmp/enabled") && in.LeafAt("snmp/community") == "" && !anyOn(in, "snmp/user") {
		errs = append(errs, fail("snmp enabled: set a community (SNMPv2c) or add an SNMPv3 user first"))
	}
	if m := num(in, "routing/bfd/detect-multiplier"); m != 0 && (m < 2 || m > 255) {
		errs = append(errs, fail("routing bfd detect-multiplier: 2-255"))
	}
	for _, l := range []string{"receive-interval", "transmit-interval"} {
		if ms := num(in, "routing/bfd/"+l); ms != 0 && (ms < 10 || ms > 60000) {
			errs = append(errs, fail("routing bfd %s: 10-60000 ms", l))
		}
	}
	return errs
}

// anyOn reports whether an entry of in's list is enabled.
func anyOn(in *datastore.Node, list string) bool {
	for _, e := range in.ListAt(list) {
		if e.Leaf("enabled") != "false" {
			return true
		}
	}
	return false
}

// normalizeInstanceServices of an instance (called from
// normalizeInstance).
func normalizeInstanceServices(c *Ctx, in *datastore.Node) {
	if ns := in.LeafListAt("dns-server/blocklist-allow"); ns != nil {
		for i, n := range ns {
			ns[i] = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(n), "*."), "."))
		}
		in.EnsureAt("dns-server").LeafLists["blocklist-allow"] = dedupe(ns)
	}
}

func normalizeSOA(c *Ctx, s *datastore.Node) error {
	// The mailbox may be written as an email address.
	if r, ok := s.Leaves["rname"]; ok {
		s.Leaves["rname"] = strings.Replace(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r), ".")), "@", ".", 1)
	}
	return nil
}

// checkDNSScope: zones and templates name SOA templates, DNSSEC policies
// and DNS templates by name, their virtual firewall's or the firewall's (the
// top level, the host's), and a virtual firewall's own shadows the
// firewall's of its name. The builder copies into a virtual firewall the
// ones its zones use, by name, so it can't have its own SOA template or
// policy of a name and use the firewall's of that name (through one of the
// firewall's DNS templates).
func checkDNSScope(c *Ctx, e *datastore.Node) []error {
	list, name := e.S.Name, e.Leaf("name")
	if list == "template" {
		return nil // a zone names its own first
	}
	clash := func(vf *datastore.Node) bool {
		if vf.EntryAt("dns-server/"+list, []string{name}) == nil || c.T.Root.EntryAt("dns-server/"+list, []string{name}) == nil {
			return false
		}
		leaf := "soa-template"
		if list == "dnssec-policy" {
			leaf = "dnssec-policy"
		}
		for _, z := range vf.ListAt("dns-server/zone") {
			t := z.Leaf("dns-template")
			if t == "" || vf.EntryAt("dns-server/template", []string{t}) != nil {
				continue
			}
			if ft := c.T.Root.EntryAt("dns-server/template", []string{t}); ft != nil && ft.Leaf(leaf) == name {
				return true
			}
		}
		return false
	}
	if vf := vfOf(e); vf != nil {
		if clash(vf) {
			return []error{fail("name: the firewall's %s %s is used here too (by a DNS template of the firewall's); name this one otherwise", strings.ReplaceAll(list, "-", " "), name)}
		}
		return nil
	}
	for _, vf := range c.T.Root.Lists["virtual-firewall"] {
		if clash(vf) {
			return []error{fail("name: %q is in use (in %s), which uses this one too", name, vf.Leaf("name"))}
		}
	}
	return nil
}

func checkDNSTemplate(c *Ctx, t *datastore.Node) []error {
	return append(checkDNSScope(c, t), checkZoneTemplate(c, t)...)
}

func checkBlocklist(c *Ctx, b *datastore.Node) []error {
	var errs []error
	if !fwconfig.ValidBlocklistName(b.Leaf("name")) {
		errs = append(errs, fail("name: lowercase letters, digits and '-', at most 32 characters"))
	}
	urls, key := b.LeafLists["urls"], b.Leaf("auth-key")
	if len(urls) == 0 || len(urls) > fwconfig.MaxBlocklistURLs {
		errs = append(errs, fail("urls: 1 to %d", fwconfig.MaxBlocklistURLs))
	}
	keyed := false
	for _, u := range urls {
		if err := fwconfig.CheckBlocklistURL(u, key != ""); err != nil {
			errs = append(errs, fail("urls: %s: %v", u, err))
		}
		keyed = keyed || strings.Contains(u, fwconfig.BlocklistKeyPlaceholder)
	}
	if key != "" && !keyed {
		errs = append(errs, fail("auth-key: put %s in the url where it goes", fwconfig.BlocklistKeyPlaceholder))
	}
	if key != "" && !fwconfig.ValidBlocklistKey(key) {
		errs = append(errs, fail("auth-key: letters, digits and . _ ~ -, at most 256 characters"))
	}
	if r := b.Leaf("refresh"); r != "" && (num(b, "refresh") < 5 || num(b, "refresh") > 10080) {
		errs = append(errs, fail("refresh: 5 to 10080 minutes (a week)"))
	}
	return errs
}

func normalizeDynDNS(c *Ctx, d *datastore.Node) error {
	if p := d.Leaf("provider"); p != "" && p != fwconfig.ProviderRFC2136 {
		clear(d, "server", "tsig-name", "tsig-algorithm", "tsig-secret")
		return nil
	}
	delete(d.Lists, "provider-setting")
	if d.Leaf("tsig-name") == "" {
		clear(d, "tsig-algorithm", "tsig-secret")
	} else if d.Leaf("tsig-algorithm") == "" {
		set(d, "tsig-algorithm", fwconfig.TSIGAlgorithms[0])
	}
	return nil
}

func checkDynDNS(c *Ctx, d *datastore.Node) []error {
	var errs []error
	if !fwconfig.ValidFileName(d.Leaf("name")) {
		errs = append(errs, fail("name: no control characters or /, not . or .., at most 255 bytes"))
	}
	p := d.Leaf("provider")
	if p == "" {
		p = fwconfig.ProviderRFC2136
	}
	if fwconfig.FindDNSProvider(p) == nil {
		return append(errs, fail("provider: no provider %q", p))
	}
	errs = append(errs, checkDynDNSDoc(d)...)
	if p != fwconfig.ProviderRFC2136 {
		return errs
	}
	if _, err := fwconfig.DynDNSServer(d.Leaf("server")); err != nil {
		errs = append(errs, fail("server: the nameserver's IP address or DNS name, optionally with a port (192.0.2.53, [2001:db8::53]:53 or ns1.example.com)"))
	}
	if d.Leaf("tsig-name") != "" {
		s := d.Leaf("tsig-secret")
		if s == "" {
			errs = append(errs, fail("tsig-secret: a TSIG key needs its secret"))
		} else if _, err := base64.StdEncoding.DecodeString(s); err != nil {
			errs = append(errs, fail("tsig-secret: base64, as in the key file"))
		}
	}
	return errs
}

func normalizeDynDNSRecord(c *Ctx, r *datastore.Node) error {
	if t, ok := r.Leaves["type"]; ok {
		r.Leaves["type"] = strings.ToUpper(t)
	}
	if t := r.Leaf("type"); t == "A" || t == "AAAA" {
		if v, ok := r.Leaves["value"]; ok {
			r.Leaves["value"] = strings.ToLower(v)
		}
	}
	return nil
}

func checkDynDNSRecord(c *Ctx, r *datastore.Node) []error {
	t := r.Leaf("type")
	ok := false
	for _, x := range fwconfig.DynDNSRecordTypes {
		ok = ok || x == t
	}
	if !ok {
		return []error{fail("type: one of %s", strings.Join(fwconfig.DynDNSRecordTypes, ", "))}
	}
	if t == "CNAME" && r.Leaf("value") == "" {
		return []error{fail("value: a CNAME needs its target")}
	}
	return nil
}

func normalizeProxyPolicy(c *Ctx, p *datastore.Node) error {
	if ds := p.LeafLists["domains"]; ds != nil {
		for i, d := range ds {
			ds[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		}
		p.LeafLists["domains"] = dedupe(ds)
	}
	if p.Leaf("challenge") == fwconfig.ChallengeHTTP01 {
		clear(p, "dns-update")
	} else {
		clear(p, "interface")
	}
	return nil
}

func checkProxyPolicy(c *Ctx, p *datastore.Node) []error {
	var errs []error
	ds := p.LeafLists["domains"]
	if len(ds) == 0 || len(ds) > 100 {
		errs = append(errs, fail("domains: 1-100 names"))
	}
	for _, d := range ds {
		if err := fwconfig.ACMEProxyDomain(d); err != nil {
			errs = append(errs, fail("domains: %v", err))
		}
	}
	if p.Leaf("challenge") == fwconfig.ChallengeHTTP01 {
		if p.Leaf("interface") == "" {
			errs = append(errs, fail("interface: pick the interface that answers the challenge"))
		}
	} else if p.Leaf("dns-update") == "" {
		errs = append(errs, fail("dns-update: pick the DNS update client that answers the challenge"))
	}
	return errs
}

func normalizeSNMPUser(c *Ctx, u *datastore.Node) error {
	if u.Leaf("priv-protocol") == "" {
		clear(u, "priv-password")
	}
	return nil
}

func checkSNMPUser(c *Ctx, u *datastore.Node) []error {
	var errs []error
	for _, e := range fwconfig.CheckSNMPUser(fwconfig.SNMPUser{Name: u.Leaf("name"), AuthProtocol: u.Leaf("auth-protocol"),
		AuthPassword: u.Leaf("auth-password"), PrivProtocol: u.Leaf("priv-protocol"), PrivPassword: u.Leaf("priv-password")}) {
		errs = append(errs, fail("%s", e))
	}
	if a := u.Leaf("auth-password"); a != "" && a == u.Leaf("priv-password") {
		errs = append(errs, fail("priv-password: use a different privacy password than the authentication one"))
	}
	return errs
}

func checkBFDInterface(c *Ctx, b *datastore.Node) []error {
	if i := instanceOf(b).Entry("interface", []string{b.Leaf("interface")}); i != nil && i.Leaf("type") == fwconfig.KindLoopback {
		return []error{fail("interface: BFD is not for loopback interfaces")}
	}
	return nil
}

func init() {
	register("/virtual-firewall/certificates/certificate", hook{normalize: normalizeCertificate, check: checkCertificate})
	register("/certificates/authority", hook{normalize: normalizeCA, check: checkCA})
	for _, p := range []string{"ospf", "ospf3"} {
		at := "/virtual-firewall/routing/" + p
		register(at+"/vrf", hook{normalize: normalizeOSPF, check: checkOSPF})
		for _, l := range []string{at + "/interface", at + "/vrf/interface"} {
			register(l, hook{normalize: normalizeOSPFInterface, check: func(c *Ctx, e *datastore.Node) []error {
				var v fwconfig.OSPFInterface
				asFW(e, &v, nil)
				errs := asErrors(fwconfig.CheckOSPFInterface(v, ospfVersion(e)))
				if ospfVersion(e) == 3 && e.Leaf("area") == "" {
					errs = append(errs, fail("area: an OSPFv3 interface needs its area"))
				}
				return append(errs, checkInVRF(e, "name")...)
			}})
		}
	}
}

// normalizeOpenVPN of an OpenVPN interface (from normalizeInterface).
func normalizeOpenVPN(c *Ctx, i *datastore.Node) error {
	clear(i, "peer-addresses") // both hosts of an HA pair have the same
	o := vpnOf(i, fwconfig.KindOpenVPN, true)
	if o.Leaf("tls-crypt") == "" {
		key, err := fwconfig.GenerateOpenVPNKey()
		if err != nil {
			return err
		}
		set(o, "tls-crypt", key)
	}
	// A role set once is required until an edit takes it away: a deleted
	// role, or one left out of a bundle, lets no one in.
	if o.Leaf("role") != "" {
		set(o, "require-role", "true")
	} else if old := vpnOf(c.old(i), fwconfig.KindOpenVPN, false); old != nil && old.Leaf("role") != "" {
		clear(o, "require-role")
	}
	return nil
}

// checkOpenVPN of an OpenVPN interface (from checkInterface).
func checkOpenVPN(c *Ctx, i *datastore.Node) []error {
	var errs []error
	in, name := instanceOf(i), i.Leaf("name")
	if i.Leaf("ipv4-mode") == fwconfig.ModeDHCP {
		errs = append(errs, fail("OpenVPN interfaces have static addresses"))
	}
	o := vpnOf(i, fwconfig.KindOpenVPN, false)
	if o == nil {
		return append(errs, fail("vpn openvpn %s: missing", name))
	}
	// Several servers, each on its own port (or listen interface).
	listen := func(n *datastore.Node) *fwconfig.OpenVPN {
		port, _ := strconv.Atoi(n.Leaf("port"))
		return &fwconfig.OpenVPN{Mode: n.Leaf("mode"), Port: port, Listen: n.Leaf("listen")}
	}
	for _, other := range in.Lists["interface"] {
		if other == i || other.Leaf("type") != fwconfig.KindOpenVPN {
			continue
		}
		if ov := vpnOf(other, fwconfig.KindOpenVPN, false); ov != nil && fwconfig.OpenVPNListenConflict(listen(o), listen(ov)) {
			errs = append(errs, fail("OpenVPN %s listens on port %s too; choose another port or listen interface", other.Leaf("name"), o.Leaf("port")))
		}
	}
	mode := o.Leaf("mode")
	var tcp []string
	if mode == fwconfig.OpenVPNAdaptive {
		tcp = o.LeafLists["tcp-addresses"]
	}
	for _, e := range fwconfig.CheckOpenVPNAddresses(mode, i.LeafLists["addresses"], tcp) {
		errs = append(errs, fail("addresses: %s", e))
	}
	if l := o.Leaf("listen"); l != "" {
		if l == name {
			errs = append(errs, fail("vpn openvpn listen: clients come in on another interface"))
		} else if !ifaceNames(c, in)[l] {
			errs = append(errs, fail("vpn openvpn listen: %s is not an interface of this virtual firewall", l))
		}
	}
	return errs
}

// isCA reports whether a certificate is an imported (or made) CA.
func isCA(crt *datastore.Node) bool {
	if crt.Leaf("source") != fwconfig.CertSourceImport {
		return false
	}
	leaf := fwconfig.ChainLeaf(crt.Leaf("full-chain"))
	return leaf != nil && leaf.IsCA
}

func normalizeCertificate(c *Ctx, crt *datastore.Node) error {
	old := c.old(crt)
	if old != nil && old.Leaf("source") != crt.Leaf("source") && old.Leaf("full-chain") == "" {
		// An ACME certificate made here becomes an imported one (generate).
	} else if old != nil && old.Leaf("source") != crt.Leaf("source") {
		return fail("source: can't change; add a new certificate")
	}
	if crt.Leaf("source") == fwconfig.CertSourceImport {
		return normalizeImported(crt)
	}
	clear(crt, "full-chain", "priv-key")
	if crt.Leaf("challenge") == fwconfig.ChallengeHTTP01 {
		clear(crt, "dns-update")
	} else {
		clear(crt, "interface")
	}
	var ds []string
	for _, d := range crt.LeafLists["domains"] {
		ds = append(ds, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), ".")))
	}
	if cn, ok := crt.Leaves["common-name"]; ok {
		cn = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cn), "."))
		crt.Leaves["common-name"] = cn
		// The common name is one of the subject alternative names.
		if cn != "" {
			ds = append([]string{cn}, ds...)
		}
	}
	if ds != nil {
		crt.LeafLists["domains"] = dedupe(ds)
	}
	return nil
}

func checkCertificate(c *Ctx, crt *datastore.Node) []error {
	var errs []error
	if !fwconfig.ValidFileName(crt.Leaf("name")) {
		errs = append(errs, fail("name: no control characters or /, not . or .., at most 255 bytes"))
	}
	if isCA(crt) {
		errs = append(errs, fail("a certificate authority is the firewall's: add it under certificates authority"))
	}
	if crt.Leaf("source") != fwconfig.CertSourceACME {
		return errs
	}
	if len(crt.LeafLists["domains"]) == 0 {
		errs = append(errs, fail("domains: at least one DNS name"))
	}
	if len(crt.Leaf("common-name")) > 64 {
		errs = append(errs, fail("common-name: at most 64 characters"))
	}
	if crt.Leaf("challenge") == fwconfig.ChallengeHTTP01 {
		if crt.Leaf("interface") == "" {
			errs = append(errs, fail("interface: pick the interface that answers the challenge"))
		}
	} else if crt.Leaf("dns-update") == "" {
		errs = append(errs, fail("dns-update: pick the DNS update client that answers the challenge"))
	}
	return errs
}

func normalizeOSPF(c *Ctx, o *datastore.Node) error {
	if !on(o, "default-originate") {
		clear(o, "default-always")
	}
	for _, a := range o.Lists["area"] {
		if a.Leaf("type") == fwconfig.AreaNormal || a.Leaf("type") == "" {
			clear(a, "no-summary")
		}
	}
	for _, r := range o.Lists["range"] {
		if on(r, "not-advertise") {
			clear(r, "cost")
		}
	}
	return nil
}

// checkOSPF: network statements and interfaces with an area are FRR's two
// ways of enabling OSPF, one at a time per routing.
func checkOSPF(c *Ctx, o *datastore.Node) []error {
	if errs := checkOSPFConfig(o); len(errs) > 0 {
		return errs
	}
	if len(o.Lists["network"]) == 0 {
		return nil
	}
	var ifs []string
	for _, i := range o.Lists["interface"] {
		if i.Leaf("area") != "" {
			ifs = append(ifs, i.Leaf("name"))
		}
	}
	if len(ifs) > 0 {
		return []error{fail("network: network statements can't be used while interfaces have an area (%s); FRR enables OSPF one way or the other", strings.Join(ifs, ", "))}
	}
	return nil
}

func normalizeOSPFInterface(c *Ctx, i *datastore.Node) error {
	switch {
	case ospfVersion(i) != 2 || i.Leaf("auth-key") == "":
		clear(i, "auth-key", "auth-key-id")
	case i.Leaf("auth-key-id") == "" || i.Leaf("auth-key-id") == "0":
		set(i, "auth-key-id", "1")
	}
	return nil
}

// normalizeImported checks an imported certificate's chain against its
// key and takes its names from it.
// normalizeCA is one of the firewall's certificate authorities: its
// certificate, a CA's, and its key.
func normalizeCA(c *Ctx, ca *datastore.Node) error {
	for _, l := range []string{"full-chain", "priv-key"} {
		if v, ok := ca.Leaves[l]; ok && v != "" {
			ca.Leaves[l] = strings.TrimSpace(v) + "\n"
		}
	}
	leaf, err := fwconfig.ParseImported(ca.Leaf("full-chain"), ca.Leaf("priv-key"))
	if err != nil {
		return fail("certificate and key: %v", err)
	}
	if !leaf.IsCA {
		return fail("full-chain: %s is not a certificate authority", leaf.Subject.CommonName)
	}
	return nil
}

func checkCA(c *Ctx, ca *datastore.Node) []error {
	if !fwconfig.ValidFileName(ca.Leaf("name")) {
		return []error{fail("name: no control characters or /, not . or .., at most 255 bytes")}
	}
	return nil
}

func normalizeImported(crt *datastore.Node) error {
	for _, l := range []string{"full-chain", "priv-key"} {
		if v, ok := crt.Leaves[l]; ok && v != "" {
			crt.Leaves[l] = strings.TrimSpace(v) + "\n"
		}
	}
	leaf, err := fwconfig.ParseImported(crt.Leaf("full-chain"), crt.Leaf("priv-key"))
	if err != nil {
		return fail("certificate and key: %v", err)
	}
	names := slices.Clone(leaf.DNSNames)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) > 0 {
		crt.LeafLists["domains"] = names
	} else {
		delete(crt.LeafLists, "domains")
	}
	clear(crt, "email", "ca", "key-type", "challenge", "interface", "dns-update")
	if cn := leaf.Subject.CommonName; cn != "" {
		crt.Leaves["common-name"] = cn
	} else {
		clear(crt, "common-name")
	}
	return nil
}
