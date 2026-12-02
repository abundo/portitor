// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// IPsec is an ipsec interface's tunnel: route-based IPsec (IKEv2, strongSwan's
// charon) over an XFRM interface. The device is bound to the tunnel's SAs and
// policies by IfID, so what the routing table sends to the interface is
// encrypted and what is decrypted comes in on it; nothing else is touched (no
// policy-mode IPsec). Design: dev/design-ipsec.md.
type IPsec struct {
	// Underlay is the interface the encrypted packets leave and arrive by
	// (the xfrm device's dev).
	Underlay string `json:"underlay"`
	// IfID binds the device to its SAs and policies: unique in the
	// instance, never 0. Set by the builder from the interface's entry id,
	// so another tunnel's change never recreates this device.
	IfID uint32 `json:"if_id"`
	// LocalAddress is the firewall's address of the tunnel; empty: the
	// underlay's, as the route towards the peer picks it.
	LocalAddress string `json:"local_address,omitempty"`
	// LocalID is the firewall's IKE identity; empty: its address.
	LocalID string `json:"local_id,omitempty"`
	// IKEProposals and ESPProposals are strongSwan proposal strings; empty:
	// IPsecDefaultIKE and IPsecDefaultESP.
	IKEProposals []string `json:"ike_proposals,omitempty"`
	ESPProposals []string `json:"esp_proposals,omitempty"`
	// IKELifetime and ChildLifetime are the rekey times in seconds; 0:
	// strongSwan's (4 h, 1 h).
	IKELifetime   int `json:"ike_lifetime,omitempty"`
	ChildLifetime int `json:"child_lifetime,omitempty"`
	// DPDDelay is the dead peer detection interval in seconds; 0:
	// IPsecDefaultDPD.
	DPDDelay int `json:"dpd_delay,omitempty"`
	// ForceEncap sends ESP in UDP (port 4500) even without NAT.
	ForceEncap bool `json:"force_encap,omitempty"`
	// Mode is IPsecSiteToSite (empty) or IPsecRemoteAccess.
	Mode string `json:"mode,omitempty"`
	// Peer is the other end of a site-to-site tunnel.
	Peer IPsecPeer `json:"peer"`
	// Server is a remote-access tunnel's: its clients, each with an
	// address of the interface's prefixes.
	Server *IPsecServer `json:"server,omitempty"`
}

// IPsecServer is a remote-access tunnel: IKEv2 clients log in with a
// password (EAP-GTC, which charon passes to the agent's RADIUS server,
// checked as a GUI login: VPNLogin and the document's Directory) or with a
// user certificate signed by ClientCACert, whose subject is CN=<user>
// (CertUsers, the users allowed). Each client gets an address of the
// interface's prefixes (IPsecPool), the interface's own address being the
// first of each.
type IPsecServer struct {
	// Certificate is the server's, an instance certificate by name;
	// clients check it.
	Certificate string `json:"certificate"`
	// Password and Certificates are the logins offered. MSCHAPv2 offers
	// directory users of Active Directory EAP-MSCHAPv2 too (the clients
	// built into Windows and Android), checked at the domain controller
	// (LDAPServer.MSCHAPv2).
	Password     bool `json:"password,omitempty"`
	Certificates bool `json:"certificates,omitempty"`
	MSCHAPv2     bool `json:"mschapv2,omitempty"`
	// ClientCACert is the PEM of the CA the users' certificates are
	// signed by, with Certificates; CertUsers the users who may log in
	// with one.
	ClientCACert string   `json:"client_ca_cert,omitempty"`
	CertUsers    []string `json:"cert_users,omitempty"`
	// VPNLogin is who may log in with a password. With two-factor login
	// the TOTP code follows the password.
	VPNLogin
	// DNS servers given to the clients.
	DNS []string `json:"dns,omitempty"`
	// Routes are the networks the clients reach through the tunnel (their
	// traffic selectors); RedirectGateway sends all their traffic.
	Routes          []string `json:"routes,omitempty"`
	RedirectGateway bool     `json:"redirect_gateway,omitempty"`
}

// Values of IPsec.Mode.
const (
	IPsecSiteToSite   = ""
	IPsecRemoteAccess = "remote-access"
)

// IPsecRADIUSPort is the port of the agent's RADIUS server, on loopback in
// each instance's namespace, which charon asks about password logins.
const IPsecRADIUSPort = 18129

// IPsecPool is the range of addresses a remote-access tunnel's clients get
// of one of the interface's addresses: after the interface's own, the first
// of its prefix, to the last but the broadcast address (IPv4).
func IPsecPool(addr string) (first, last netip.Addr, ok bool) {
	pfx, err := netip.ParsePrefix(addr)
	if err != nil {
		return
	}
	n := pfx.Masked()
	if pfx.Addr() != n.Addr().Next() {
		return
	}
	first = pfx.Addr().Next()
	last = lastAddr(n)
	if pfx.Addr().Is4() {
		last = last.Prev()
	}
	return first, last, first.IsValid() && last.IsValid() && first.Compare(last) <= 0
}

// RemoteAccess is the tunnel's server when it is a remote-access one.
func (s *IPsec) RemoteAccess() *IPsecServer {
	if s.Mode == IPsecRemoteAccess {
		return s.Server
	}
	return nil
}

// IPsecPeer is the other end of a site-to-site tunnel and how each end
// proves who it is.
type IPsecPeer struct {
	// Address is the peer's address or DNS name (charon resolves it).
	Address string `json:"address"`
	// RemoteID is the peer's IKE identity; empty: its address.
	RemoteID string `json:"remote_id,omitempty"`
	// Auth is IPsecAuthPSK or IPsecAuthCertificate.
	Auth string `json:"auth"`
	// PSK is the pre-shared key, with IPsecAuthPSK.
	PSK string `json:"psk,omitempty" secret:"true"`
	// Certificate is the firewall's, an instance certificate by name, and
	// CACert the PEM of the CA the peer's certificate must be signed by,
	// with IPsecAuthCertificate.
	Certificate string `json:"certificate,omitempty"`
	CACert      string `json:"ca_cert,omitempty"`
	// LocalTS and RemoteTS are the traffic selectors; empty: everything
	// of both IP versions, the routes deciding what goes through.
	LocalTS  []string `json:"local_ts,omitempty"`
	RemoteTS []string `json:"remote_ts,omitempty"`
	// Start is IPsecStartAlways (empty), IPsecStartOnDemand or
	// IPsecStartPassive.
	Start string `json:"start,omitempty"`
}

// KindIPsec is an ipsec interface's kind: an XFRM device, IPsec.
const KindIPsec = "ipsec"

// IPsec authentications.
const (
	IPsecAuthPSK         = "psk"
	IPsecAuthCertificate = "certificate"
)

// IPsecAuths are the values of IPsecPeer.Auth.
var IPsecAuths = []string{IPsecAuthPSK, IPsecAuthCertificate}

// When a site-to-site tunnel is set up: kept up from this end (always),
// when traffic is routed into it (on-demand), or only by the peer
// (passive).
const (
	IPsecStartAlways   = ""
	IPsecStartOnDemand = "on-demand"
	IPsecStartPassive  = "passive"
)

// IPsecStarts are the values of IPsecPeer.Start.
var IPsecStarts = []string{IPsecStartAlways, IPsecStartOnDemand, IPsecStartPassive}

// The defaults: strongSwan's modern proposals, and DPD every 30 s.
var (
	IPsecDefaultIKE = []string{"aes256gcm16-prfsha384-ecp384", "aes128gcm16-prfsha256-x25519", "aes256-sha256-modp2048"}
	IPsecDefaultESP = []string{"aes256gcm16", "aes128gcm16", "aes256-sha256"}
)

// IPsecDefaultDPD is the default dead peer detection interval, seconds.
const IPsecDefaultDPD = 30

// IPsecDefaultMTU is an ipsec interface's MTU when none is set: room for
// ESP in UDP with IPv4 or IPv6 outside.
const IPsecDefaultMTU = 1400

// IPsecProtocolESP is the IP protocol number of ESP.
const IPsecProtocolESP = 50

// The IKE ports: IKE, and IKE and ESP in UDP (NAT traversal, MOBIKE).
const (
	IPsecPortIKE  = 500
	IPsecPortNATT = 4500
)

var (
	// A strongSwan proposal: algorithms joined by '-'.
	ipsecProposalRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+){0,15}$`)
	// A DNS name for the peer.
	ipsecHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$`)
)

// ValidIPsecID reports whether s may be an IKE identity: an address, a
// name, an email, a DN or a key id, without quotes or backslashes (it is
// quoted in swanctl.conf).
func ValidIPsecID(s string) bool {
	return s != "" && len(s) <= 255 && !strings.ContainsFunc(s, func(r rune) bool {
		return r == '"' || r == '\\' || r > unicode.MaxASCII || !unicode.IsPrint(r)
	})
}

// ValidIPsecPSK reports whether s may be a pre-shared key: 16 to 256
// printable characters, without quotes or backslashes.
func ValidIPsecPSK(s string) bool {
	return len(s) >= 16 && len(s) <= 256 && !strings.ContainsFunc(s, func(r rune) bool {
		return r == '"' || r == '\\' || r > unicode.MaxASCII || !unicode.IsPrint(r)
	})
}

// GenerateIPsecPSK makes a random pre-shared key: 32 bytes, base64.
func GenerateIPsecPSK() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// PeerAddr is the peer's address, when it is one (not a name).
func (p IPsecPeer) PeerAddr() (netip.Addr, bool) {
	a, err := netip.ParseAddr(p.Address)
	return a, err == nil
}

// IKE and ESP are the proposals, the defaults when none are set.
func (s *IPsec) IKE() []string {
	if len(s.IKEProposals) == 0 {
		return IPsecDefaultIKE
	}
	return s.IKEProposals
}

func (s *IPsec) ESP() []string {
	if len(s.ESPProposals) == 0 {
		return IPsecDefaultESP
	}
	return s.ESPProposals
}

// DPD is the dead peer detection interval in seconds.
func (s *IPsec) DPD() int {
	if s.DPDDelay == 0 {
		return IPsecDefaultDPD
	}
	return s.DPDDelay
}

// IPsecTunnels are the instance's enabled ipsec interfaces.
func (in *Instance) IPsecTunnels() []*Interface {
	var out []*Interface
	for i := range in.Interfaces {
		if ifc := &in.Interfaces[i]; ifc.Kind == KindIPsec && ifc.Enabled && ifc.IPsec != nil {
			out = append(out, ifc)
		}
	}
	return out
}

func (v *validator) ipsec(p string, in *Instance, ifc *Interface) {
	s := ifc.IPsec
	if s == nil {
		v.addf("%s: ipsec settings missing", p)
		return
	}
	if ifc.IPv4Mode == ModeDHCP {
		v.addf("%s: an ipsec interface has static addresses", p)
	}
	u := in.Interface(s.Underlay)
	switch {
	case u == nil:
		v.addf("%s: unknown underlay interface %q", p, s.Underlay)
	case u.Kind == KindIPsec:
		v.addf("%s: underlay %q is an ipsec interface", p, s.Underlay)
	}
	if s.IfID == 0 {
		v.addf("%s: missing if_id", p)
	}
	for _, o := range in.Interfaces {
		if o.Name != ifc.Name && o.Kind == KindIPsec && o.IPsec != nil && o.IPsec.IfID == s.IfID {
			v.addf("%s: if_id %d is also %s's", p, s.IfID, o.Name)
		}
	}
	if s.LocalAddress != "" {
		if a, err := netip.ParseAddr(s.LocalAddress); err != nil || a.String() != s.LocalAddress || a.IsUnspecified() || a.IsMulticast() {
			v.addf("%s: invalid local address %q", p, s.LocalAddress)
		}
	}
	if s.LocalID != "" && !ValidIPsecID(s.LocalID) {
		v.addf("%s: invalid local id %q", p, s.LocalID)
	}
	for _, list := range [][]string{s.IKEProposals, s.ESPProposals} {
		for _, pr := range list {
			if !ipsecProposalRe.MatchString(pr) {
				v.addf("%s: invalid proposal %q", p, pr)
			}
		}
	}
	for _, n := range []int{s.IKELifetime, s.ChildLifetime} {
		if n != 0 && (n < 300 || n > 7*86400) {
			v.addf("%s: lifetime %d s out of range (300-604800)", p, n)
		}
	}
	if s.DPDDelay != 0 && (s.DPDDelay < 5 || s.DPDDelay > 3600) {
		v.addf("%s: dpd delay %d s out of range (5-3600)", p, s.DPDDelay)
	}
	switch s.Mode {
	case IPsecSiteToSite:
		v.ipsecPeer(p, in, ifc, s.Peer)
	case IPsecRemoteAccess:
		v.ipsecServer(p, in, ifc, s.Server)
	default:
		v.addf("%s: invalid mode %q", p, s.Mode)
	}
}

func (v *validator) ipsecServer(p string, in *Instance, ifc *Interface, x *IPsecServer) {
	if x == nil {
		v.addf("%s: remote-access settings missing", p)
		return
	}
	for _, o := range in.Interfaces {
		if o.Name != ifc.Name && o.Kind == KindIPsec && o.IPsec != nil && o.IPsec.Mode == IPsecRemoteAccess {
			v.addf("%s: at most one remote-access IPsec interface per virtual firewall (also %s)", p, o.Name)
		}
	}
	if (ifc.Enabled || x.Certificate != "") && !slices.ContainsFunc(in.Certificates, func(c Certificate) bool { return c.Name == x.Certificate }) {
		v.addf("%s: unknown certificate %q", p, x.Certificate)
	}
	if !x.Password && !x.Certificates {
		v.addf("%s: offer password or certificate logins", p)
	}
	if x.MSCHAPv2 && !x.Password {
		v.addf("%s: MS-CHAPv2 is a password login: turn password logins on", p)
	}
	if x.Certificates {
		if !validCACert(x.ClientCACert) {
			v.addf("%s: invalid client CA certificate", p)
		}
		for _, u := range x.CertUsers {
			if !ValidVPNUser(u) {
				v.addf("%s: invalid certificate user %q", p, u)
			}
		}
	}
	v.vpnLogin(p, x.VPNLogin)
	fams := map[bool]bool{}
	for _, a := range ifc.Addresses {
		pfx, err := netip.ParsePrefix(a)
		if err != nil {
			continue // reported with the interface's addresses
		}
		if fams[pfx.Addr().Is4()] {
			v.addf("%s: one address per IP version", p)
		}
		fams[pfx.Addr().Is4()] = true
		if _, _, ok := IPsecPool(a); !ok {
			v.addf("%s: address %s: the clients' pool is the rest of its prefix, so it must be the prefix's first address and leave room (an IPv4 prefix of /30 or shorter)", p, a)
		}
	}
	if len(fams) == 0 {
		v.addf("%s: a remote-access tunnel needs an IPv4 or IPv6 address: its prefix is the clients'", p)
	}
	for _, d := range x.DNS {
		if a, err := netip.ParseAddr(d); err != nil || a.String() != d {
			v.addf("%s: invalid DNS server %q", p, d)
		}
	}
	for _, r := range x.Routes {
		if pfx, err := netip.ParsePrefix(r); err != nil || pfx.Masked() != pfx {
			v.addf("%s: invalid route %q", p, r)
		}
	}
}

func (v *validator) ipsecPeer(p string, in *Instance, ifc *Interface, peer IPsecPeer) {
	if a, ok := peer.PeerAddr(); ok {
		if a.String() != peer.Address || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
			v.addf("%s: invalid peer address %q", p, peer.Address)
		}
	} else if len(peer.Address) > 253 || !ipsecHostRe.MatchString(peer.Address) {
		v.addf("%s: invalid peer address %q (an address or a DNS name)", p, peer.Address)
	}
	if peer.RemoteID != "" && !ValidIPsecID(peer.RemoteID) {
		v.addf("%s: invalid remote id %q", p, peer.RemoteID)
	}
	if !slices.Contains(IPsecStarts, peer.Start) {
		v.addf("%s: start must be one of %q", p, IPsecStarts)
	}
	switch peer.Auth {
	case IPsecAuthPSK:
		if !ValidIPsecPSK(peer.PSK) {
			v.addf("%s: the pre-shared key must be 16-256 printable characters, without quotes or backslashes", p)
		}
	case IPsecAuthCertificate:
		// A disabled tunnel isn't run, so it may be without one yet.
		if (ifc.Enabled || peer.Certificate != "") && !slices.ContainsFunc(in.Certificates, func(c Certificate) bool { return c.Name == peer.Certificate }) {
			v.addf("%s: unknown certificate %q", p, peer.Certificate)
		}
		if !validCACert(peer.CACert) {
			v.addf("%s: invalid peer CA certificate", p)
		}
	default:
		v.addf("%s: auth must be one of %q", p, IPsecAuths)
	}
	for _, list := range [][]string{peer.LocalTS, peer.RemoteTS} {
		for _, ts := range list {
			if pfx, err := netip.ParsePrefix(ts); err != nil || pfx.Masked() != pfx {
				v.addf("%s: invalid traffic selector %q", p, ts)
			}
		}
	}
}

// validCACert reports whether s is one PEM certificate of a CA, and
// nothing else.
func validCACert(s string) bool {
	b, rest := pem.Decode([]byte(s))
	if b == nil || b.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return false
	}
	c, err := x509.ParseCertificate(b.Bytes)
	return err == nil && c.IsCA
}
