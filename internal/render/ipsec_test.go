// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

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

	"github.com/abundo/portitor/internal/fwconfig"
)

func TestSwanctlConf(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	p := DefaultPaths()
	f := p.Files(in)

	conf := SwanctlConf(in, f, p)
	for _, want := range []string{
		"\tipsec0 {\n\t\tversion = 2\n\t\tlocal_addrs = %any\n\t\tremote_addrs = 198.51.100.20\n",
		"\t\tproposals = aes256gcm16-prfsha384-ecp384,aes128gcm16-prfsha256-x25519,aes256-sha256-modp2048\n",
		"\t\tif_id_in = 7\n\t\tif_id_out = 7\n\t\tdpd_delay = 30s\n\t\tunique = replace\n\t\tkeyingtries = 0\n",
		"\t\tlocal {\n\t\t\tauth = psk\n\t\t}\n\t\tremote {\n\t\t\tauth = psk\n\t\t\tid = \"198.51.100.20\"\n\t\t}\n",
		"\t\t\t\tlocal_ts = 0.0.0.0/0,::/0\n\t\t\t\tremote_ts = 0.0.0.0/0,::/0\n\t\t\t\tesp_proposals = aes256gcm16,aes128gcm16,aes256-sha256\n",
		"\t\t\t\tstart_action = start\n\t\t\t\tdpd_action = restart\n\t\t\t\tclose_action = start\n",
		"secrets {\n\tike-ipsec0 {\n\t\tid = \"198.51.100.20\"\n\t\tsecret = \"an-example-key-0123456789\"\n\t}\n}\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}

	// Certificates, a passive peer by name, selectors and the rest.
	s := in.Interface("ipsec0").IPsec
	s.LocalAddress, s.LocalID, s.ForceEncap, s.IKELifetime, s.ChildLifetime = "192.0.2.1", "fw.example.org", true, 7200, 1800
	s.Peer = fwconfig.IPsecPeer{Address: "peer.example.org", RemoteID: "CN=peer", Auth: fwconfig.IPsecAuthCertificate, Certificate: "www",
		CACert: "PEM", LocalTS: []string{"192.168.1.0/24"}, RemoteTS: []string{"10.1.0.0/16", "fd01::/48"}, Start: fwconfig.IPsecStartPassive}
	conf = SwanctlConf(in, f, p)
	for _, want := range []string{
		"\t\tlocal_addrs = 192.0.2.1\n\t\tremote_addrs = peer.example.org\n",
		"\t\trekey_time = 7200s\n\t\tencap = yes\n\t\tlocal {",
		"\t\t\tauth = pubkey\n\t\t\tid = \"fw.example.org\"\n\t\t\tcerts = /var/lib/portitor/certificates/main/www/fullchain.pem\n",
		"\t\t\tauth = pubkey\n\t\t\tid = \"CN=peer\"\n\t\t\tcacerts = /etc/portitor/strongswan/main/ca-ipsec0.pem\n",
		"\t\t\t\tlocal_ts = 192.168.1.0/24\n\t\t\t\tremote_ts = 10.1.0.0/16,fd01::/48\n",
		"\t\t\t\trekey_time = 1800s\n\t\t\t\tstart_action = none\n\t\t\t\tdpd_action = clear\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("certificate: missing %q in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "keyingtries") {
		t.Errorf("a passive tunnel keeps trying:\n%s", conf)
	}
}

func TestStrongSwanConf(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	conf := StrongSwanConf(in, DefaultPaths().Files(in), "")
	for _, want := range []string{
		"\tinstall_routes = no\n\tinstall_virtual_ip = no\n",
		"\t\tvici {\n\t\t\tsocket = unix:///run/portitor/strongswan/main/charon.vici\n\t\t}\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
}

func TestIPsecBundleAndRules(t *testing.T) {
	doc := fwconfig.SampleDocument()
	b, err := Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()})
	if err != nil {
		t.Fatal(err)
	}
	f := DefaultPaths().Files(&doc.Instances[0])
	sw := b.File(f.Swanctl)
	if sw == nil || !sw.Secret || sw.Mode != 0o600 || b.File(f.StrongSwan) == nil {
		t.Fatalf("swanctl.conf %+v", sw)
	}
	for _, r := range b.Redacted() {
		if r.Path == f.Swanctl && (strings.Contains(r.Content, "an-example-key") || !strings.Contains(r.Content, "secret = <redacted>")) {
			t.Errorf("not redacted:\n%s", r.Content)
		}
	}
	nft := b.File(f.Nftables).Content
	for _, want := range []string{
		`ip saddr 198.51.100.20 iifname "eth0" udp dport { 500, 4500 } accept comment "auto: ipsec ipsec0"`,
		`ip saddr 198.51.100.20 iifname "eth0" meta l4proto esp accept comment "auto: ipsec ipsec0"`,
		`oifname "eth0" ip daddr 198.51.100.20 udp dport { 500, 4500 } accept comment "auto: ipsec ipsec0"`,
		`oifname "eth0" ip daddr 198.51.100.20 meta l4proto esp accept comment "auto: ipsec ipsec0"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("nft: missing %q", want)
		}
	}
	// A disabled tunnel renders nothing.
	doc.Instances[0].Interface("ipsec0").Enabled = false
	if b, _ = Render(doc, Options{Paths: DefaultPaths(), Units: DefaultUnits()}); b.File(f.Swanctl) != nil {
		t.Errorf("disabled tunnel rendered")
	}
}

// caPEM is a CA certificate made for the test.
func caPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Users CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// raDoc is the sample with ipsec0 a remote-access tunnel.
func raDoc(t *testing.T) fwconfig.Document {
	doc := fwconfig.SampleDocument()
	ifc := doc.Instances[0].Interface("ipsec0")
	ifc.Addresses = []string{"10.20.0.1/24", "fd00:20::1/64"}
	ifc.IPsec.Mode, ifc.IPsec.Peer = fwconfig.IPsecRemoteAccess, fwconfig.IPsecPeer{}
	ifc.IPsec.Server = &fwconfig.IPsecServer{Certificate: "www", Password: true, Certificates: true, ClientCACert: caPEM(t),
		CertUsers: []string{"alice", "bob"}, DNS: []string{"10.20.0.1"}, Routes: []string{"192.168.1.0/24"}}
	return doc
}

func TestSwanctlRemoteAccess(t *testing.T) {
	doc := raDoc(t)
	in := &doc.Instances[0]
	p := DefaultPaths()
	conf := SwanctlConf(in, p.Files(in), p)
	for _, want := range []string{
		"\tipsec0 {\n\t\tversion = 2\n\t\tproposals = ",
		"\t\tunique = never\n\t\tpools = ipsec0-pool0,ipsec0-pool1\n",
		"\t\tlocal {\n\t\t\tauth = pubkey\n\t\t\tid = \"www.example.com\"\n\t\t\tcerts = /var/lib/portitor/certificates/main/www/fullchain.pem\n\t\t}\n\t\tremote {\n\t\t\tauth = eap-radius\n\t\t\teap_id = %any\n\t\t}\n",
		"\t\t\t\tlocal_ts = 192.168.1.0/24\n",
		"\tipsec0-cert0 {\n",
		"\t\t\tauth = pubkey\n\t\t\tid = \"alice\"\n\t\t\tcacerts = /etc/portitor/strongswan/main/ca-ipsec0.pem\n",
		"\tipsec0-cert1 {\n",
		"\tipsec0-pool0 {\n\t\taddrs = 10.20.0.2-10.20.0.254\n\t\tdns = 10.20.0.1\n\t}\n",
		"\tipsec0-pool1 {\n\t\taddrs = fd00:20::2-fd00:20::ffff:ffff:ffff:ffff\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	if got := IPsecKeyCertificates(in); strings.Join(got, ",") != "www" {
		t.Errorf("key certificates %v", got)
	}
	if strings.Contains(conf, "remote_addrs") || strings.Contains(conf, "ike-ipsec0") || strings.Contains(conf, "private-") {
		t.Errorf("site-to-site settings in a remote-access tunnel:\n%s", conf)
	}
	in.Interface("ipsec0").IPsec.Server.RedirectGateway = true
	if conf = SwanctlConf(in, p.Files(in), p); !strings.Contains(conf, "local_ts = 0.0.0.0/0,::/0") {
		t.Errorf("redirect-gateway:\n%s", conf)
	}

	sw := StrongSwanConf(in, p.Files(in), "s3cret")
	if !strings.Contains(sw, "\t\teap-radius {\n\t\t\tserver = 127.0.0.1\n\t\t\tport = 18129\n\t\t\tsecret = \"s3cret\"\n\t\t}\n") {
		t.Errorf("eap-radius:\n%s", sw)
	}
	b, err := Render(doc, Options{Paths: p, Units: DefaultUnits(), IPsecRADIUS: "s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	if f := b.File(p.Files(in).StrongSwan); f == nil || !f.Secret || f.Mode != 0o600 {
		t.Errorf("strongswan.conf with the secret: %+v", f)
	}
	for _, r := range b.Redacted() {
		if strings.Contains(r.Content, "s3cret") {
			t.Errorf("%s: secret not redacted", r.Path)
		}
	}
}
