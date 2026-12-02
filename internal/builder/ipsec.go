// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package builder

import (
	"encoding/pem"
	"slices"

	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/models"
)

// ipsec is an ipsec interface's tunnel. Its if_id is the interface's
// entry id, which never changes, so another tunnel's change never
// recreates this one's device. The certificate is the instance's by name,
// the peer's CA the firewall's certificate authority's certificate (the
// CA itself, not its key, which stays here).
func (d *data) ipsec(mi *models.Instance, mif *models.Interface, addf func(string, ...any)) *fwconfig.IPsec {
	s := &fwconfig.IPsec{
		Underlay: mif.IpsecUnderlay, IfID: uint32(mif.ID), LocalAddress: mif.IpsecLocalAddress, LocalID: mif.IpsecLocalId,
		IKEProposals: slices.Clone([]string(mif.IpsecIkeProposals)), ESPProposals: slices.Clone([]string(mif.IpsecEspProposals)),
		IKELifetime: mif.IpsecIkeLifetime, ChildLifetime: mif.IpsecChildLifetime, DPDDelay: mif.IpsecDpdDelay, ForceEncap: mif.IpsecForceEncap,
		Peer: fwconfig.IPsecPeer{
			Address: mif.IpsecPeerAddress, RemoteID: mif.IpsecRemoteId, Auth: mif.IpsecAuth,
			LocalTS: slices.Clone([]string(mif.IpsecLocalTs)), RemoteTS: slices.Clone([]string(mif.IpsecRemoteTs)),
		},
	}
	if mif.IpsecMode == fwconfig.IPsecRemoteAccess {
		s.Mode, s.Peer = fwconfig.IPsecRemoteAccess, fwconfig.IPsecPeer{}
		s.Server = d.ipsecServer(mi, mif, addf)
		return s
	}
	if s.Peer.Auth == "" {
		s.Peer.Auth = fwconfig.IPsecAuthPSK
	}
	if mif.IpsecStart != "always" {
		s.Peer.Start = mif.IpsecStart
	}
	switch s.Peer.Auth {
	case fwconfig.IPsecAuthPSK:
		s.Peer.PSK = mif.IpsecPsk
	case fwconfig.IPsecAuthCertificate:
		i := slices.IndexFunc(d.Certificates, func(c models.Certificate) bool {
			return mif.IpsecCertificateID != nil && c.ID == *mif.IpsecCertificateID && c.InstanceID == mi.ID
		})
		switch {
		case i < 0 && !mif.Enabled:
		case i < 0:
			addf("instance %s: IPsec %s: choose a certificate of this virtual firewall", mi.Name, mif.Name)
		case !d.Certificates[i].Enabled:
			addf("instance %s: IPsec %s: its certificate %s is disabled", mi.Name, mif.Name, d.Certificates[i].Name)
		default:
			s.Peer.Certificate = d.Certificates[i].Name
		}
		if ca := d.firewallCACert(mif.IpsecPeerCa); ca != "" {
			s.Peer.CACert = ca
		} else if mif.Enabled {
			addf("instance %s: IPsec %s: choose the certificate authority of the peer's certificate", mi.Name, mif.Name)
		}
	}
	return s
}

// ipsecServer is a remote-access tunnel's server: its certificate, who
// may log in with a password (as OpenVPN's), and with a certificate the
// users not denied (CN=<user> in the certificate, signed by the client CA).
func (d *data) ipsecServer(mi *models.Instance, mif *models.Interface, addf func(string, ...any)) *fwconfig.IPsecServer {
	x := &fwconfig.IPsecServer{
		Password: mif.IpsecRaPassword, Certificates: mif.IpsecRaCertificates, MSCHAPv2: mif.IpsecRaMschapv2,
		VPNLogin: d.vpnLogin(mif.IpsecRaRequireRole, mif.IpsecRaRoleID, mif.IpsecRaTwoFactor),
		DNS:      slices.Clone([]string(mif.IpsecRaDns)), Routes: slices.Clone([]string(mif.IpsecRaRoutes)),
		RedirectGateway: mif.IpsecRaRedirectGateway,
	}
	i := slices.IndexFunc(d.Certificates, func(c models.Certificate) bool {
		return mif.IpsecRaCertificateID != nil && c.ID == *mif.IpsecRaCertificateID && c.InstanceID == mi.ID
	})
	switch {
	case i < 0 && !mif.Enabled:
	case i < 0:
		addf("instance %s: IPsec %s: choose the server's certificate, of this virtual firewall", mi.Name, mif.Name)
	case !d.Certificates[i].Enabled:
		addf("instance %s: IPsec %s: its certificate %s is disabled", mi.Name, mif.Name, d.Certificates[i].Name)
	default:
		x.Certificate = d.Certificates[i].Name
	}
	if x.Certificates {
		if ca := d.firewallCACert(mif.IpsecRaClientCa); ca != "" {
			x.ClientCACert = ca
		} else if mif.Enabled {
			addf("instance %s: IPsec %s: choose the certificate authority of the users' certificates", mi.Name, mif.Name)
		}
		// The users who may log in: a certificate carries no groups, so a
		// directory user outside the role's members is not one of them.
		for _, u := range x.Users {
			if !u.Denied {
				x.CertUsers = append(x.CertUsers, u.Name)
			}
		}
	}
	return x
}

// firewallCACert is the PEM of the firewall's certificate authority name:
// the first certificate of its chain, when that is a CA.
func (d *data) firewallCACert(name string) string {
	if name == "" || d.tree == nil {
		return ""
	}
	ca := d.tree.Root.EntryAt("certificates/authority", []string{name})
	if ca == nil {
		return ""
	}
	c := fwconfig.ChainLeaf(ca.Leaf("full-chain"))
	if c == nil || !c.IsCA {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}
