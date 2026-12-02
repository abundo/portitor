// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// testCAPEM is a CA certificate made for the test, PEM; ca says whether it
// may sign.
func testCAPEM(t *testing.T, ca bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Peer CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestValidateIPsec(t *testing.T) {
	if d := SampleDocument(); d.Validate() != nil {
		t.Fatalf("sample: %v", d.Validate())
	}
	ipsec := func(d *Document) *Interface { return d.Instances[0].Interface("ipsec0") }
	ca, notCA := testCAPEM(t, true), testCAPEM(t, false)
	certAuth := func(d *Document) *IPsecPeer {
		p := &ipsec(d).IPsec.Peer
		p.Auth, p.PSK, p.Certificate, p.CACert = IPsecAuthCertificate, "", "www", ca
		return p
	}
	if d := SampleDocument(); certAuth(&d) != nil {
		if err := d.Validate(); err != nil {
			t.Errorf("certificate auth: %v", err)
		}
	}
	for _, c := range []struct {
		name   string
		mutate func(*Document)
		want   string
	}{
		{"missing", func(d *Document) { ipsec(d).IPsec = nil }, "ipsec settings missing"},
		{"underlay", func(d *Document) { ipsec(d).IPsec.Underlay = "eth9" }, `unknown underlay interface "eth9"`},
		{"underlay ipsec", func(d *Document) { ipsec(d).IPsec.Underlay = "ipsec0" }, "is an ipsec interface"},
		{"if_id", func(d *Document) { ipsec(d).IPsec.IfID = 0 }, "missing if_id"},
		{"if_id twice", func(d *Document) {
			o := *ipsec(d)
			s := *o.IPsec
			o.Name, o.Addresses, o.IPsec = "ipsec1", []string{"169.254.21.1/30"}, &s
			d.Instances[0].Interfaces = append(d.Instances[0].Interfaces, o)
		}, "if_id 7 is also"},
		{"dhcp", func(d *Document) { ipsec(d).IPv4Mode = ModeDHCP }, "dhcp client is not supported on ipsec"},
		{"local address", func(d *Document) { ipsec(d).IPsec.LocalAddress = "192.0.2.1/24" }, "invalid local address"},
		{"local id quote", func(d *Document) { ipsec(d).IPsec.LocalID = `a"b` }, "invalid local id"},
		{"remote id newline", func(d *Document) { ipsec(d).IPsec.Peer.RemoteID = "a\nb" }, "invalid remote id"},
		{"proposal", func(d *Document) { ipsec(d).IPsec.IKEProposals = []string{"aes256 sha256"} }, `invalid proposal "aes256 sha256"`},
		{"esp proposal", func(d *Document) { ipsec(d).IPsec.ESPProposals = []string{"aes256}"} }, "invalid proposal"},
		{"lifetime", func(d *Document) { ipsec(d).IPsec.ChildLifetime = 10 }, "lifetime 10 s out of range"},
		{"dpd", func(d *Document) { ipsec(d).IPsec.DPDDelay = 1 }, "dpd delay 1 s out of range"},
		{"peer", func(d *Document) { ipsec(d).IPsec.Peer.Address = "peer example" }, "invalid peer address"},
		{"peer loopback", func(d *Document) { ipsec(d).IPsec.Peer.Address = "127.0.0.1" }, "invalid peer address"},
		{"start", func(d *Document) { ipsec(d).IPsec.Peer.Start = "later" }, "start must be one of"},
		{"auth", func(d *Document) { ipsec(d).IPsec.Peer.Auth = "eap" }, "auth must be one of"},
		{"short psk", func(d *Document) { ipsec(d).IPsec.Peer.PSK = "short" }, "pre-shared key must be"},
		{"psk quote", func(d *Document) { ipsec(d).IPsec.Peer.PSK = `0123456789abcdef"` }, "pre-shared key must be"},
		{"certificate", func(d *Document) { certAuth(d).Certificate = "nope" }, `unknown certificate "nope"`},
		{"ca", func(d *Document) { certAuth(d).CACert = "x" }, "invalid peer CA certificate"},
		{"not a ca", func(d *Document) { certAuth(d).CACert = notCA }, "invalid peer CA certificate"},
		{"ca and more", func(d *Document) { certAuth(d).CACert = ca + "junk" }, "invalid peer CA certificate"},
		{"selector", func(d *Document) { ipsec(d).IPsec.Peer.RemoteTS = []string{"10.0.0.1/8"} }, "invalid traffic selector"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := SampleDocument()
			c.mutate(&d)
			err := d.Validate()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestValidateIPsecRemoteAccess(t *testing.T) {
	ra := func(d *Document) *Interface {
		ifc := d.Instances[0].Interface("ipsec0")
		ifc.Addresses = []string{"10.20.0.1/24"}
		ifc.IPsec.Mode, ifc.IPsec.Peer = IPsecRemoteAccess, IPsecPeer{}
		ifc.IPsec.Server = &IPsecServer{Certificate: "www", Password: true}
		return ifc
	}
	if d := SampleDocument(); ra(&d) != nil && d.Validate() != nil {
		t.Fatalf("remote access: %v", d.Validate())
	}
	for _, c := range []struct {
		name   string
		mutate func(*Interface)
		want   string
	}{
		{"mode", func(i *Interface) { i.IPsec.Mode = "both" }, "invalid mode"},
		{"no server", func(i *Interface) { i.IPsec.Server = nil }, "remote-access settings missing"},
		{"no logins", func(i *Interface) { i.IPsec.Server.Password = false }, "offer password or certificate logins"},
		{"certificate", func(i *Interface) { i.IPsec.Server.Certificate = "nope" }, `unknown certificate "nope"`},
		{"client ca", func(i *Interface) { i.IPsec.Server.Certificates = true }, "invalid client CA certificate"},
		{"not first", func(i *Interface) { i.Addresses = []string{"10.20.0.7/24"} }, "must be the prefix's first address"},
		{"too small", func(i *Interface) { i.Addresses = []string{"10.20.0.1/31"} }, "must be the prefix's first address"},
		{"no address", func(i *Interface) { i.Addresses = nil }, "needs an IPv4 or IPv6 address"},
		{"dns", func(i *Interface) { i.IPsec.Server.DNS = []string{"dns.example"} }, "invalid DNS server"},
		{"route", func(i *Interface) { i.IPsec.Server.Routes = []string{"10.0.0.1/8"} }, "invalid route"},
		{"two-factor", func(i *Interface) { i.IPsec.Server.TwoFactor = "sms" }, "two-factor must be one of"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := SampleDocument()
			c.mutate(ra(&d))
			if err := d.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}
