// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/builder"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/models"
)

func TestIPsec(t *testing.T) {
	env := newEnv(t)
	env.host("main")
	env.put("instance=main/interface=eth0", map[string]any{"type": "physical", "enabled": true, "addresses": []string{"192.0.2.1/24"}})

	iface := map[string]any{"type": "ipsec", "enabled": true, "ipv4-mode": "static", "addresses": []string{"169.254.20.1/30"}}
	base := map[string]any{"underlay": "eth0", "peer": map[string]any{"address": "198.51.100.20", "psk": "an-example-key-0123456789"}}
	for what, change := range map[string]struct{ iface, vpn map[string]any }{
		"underlay":     {vpn: map[string]any{"underlay": "eth9"}},
		"underlay own": {vpn: map[string]any{"underlay": "ipsec0"}},
		"short psk":    {vpn: map[string]any{"peer": map[string]any{"address": "198.51.100.20", "psk": "short"}}},
		"no psk":       {vpn: map[string]any{"peer": map[string]any{"address": "198.51.100.20"}}},
		"peer":         {vpn: map[string]any{"peer": map[string]any{"address": "peer example", "psk": "an-example-key-0123456789"}}},
		"proposal":     {vpn: map[string]any{"ike-proposals": []string{"aes 256"}}},
		"lifetime":     {vpn: map[string]any{"child-lifetime": 10}},
		"dhcp":         {iface: map[string]any{"ipv4-mode": "dhcp"}},
		"no ca":        {vpn: map[string]any{"peer": map[string]any{"address": "198.51.100.20", "auth": "certificate"}}},
	} {
		i, v := maps.Clone(iface), maps.Clone(base)
		maps.Copy(i, change.iface)
		maps.Copy(v, change.vpn)
		if rec := env.ifaceVPN("main", "ipsec0", i, v); rec.Code != http.StatusBadRequest {
			t.Errorf("%s accepted: %d %s", what, rec.Code, rec.Body)
		}
	}
	env.mustIfaceVPN("main", "ipsec0", iface, base)
	if rec := env.do("GET", "/api/config/candidate/instance=main/vpn/ipsec=ipsec0", nil); strings.Contains(rec.Body.String(), "an-example-key") {
		t.Errorf("the pre-shared key read back: %s", rec.Body)
	}

	// The document: the tunnel, its if_id the interface's entry id.
	doc, err := builder.Build(env.input(), 1)
	if err != nil {
		t.Fatal(err)
	}
	ifc := doc.Instance("main").Interface("ipsec0")
	if ifc == nil || ifc.IPsec == nil {
		t.Fatalf("no tunnel: %+v", ifc)
	}
	s := ifc.IPsec
	if s.Underlay != "eth0" || s.IfID == 0 || s.Peer.Address != "198.51.100.20" || s.Peer.Auth != fwconfig.IPsecAuthPSK ||
		s.Peer.PSK != "an-example-key-0123456789" || s.Peer.Start != fwconfig.IPsecStartAlways {
		t.Errorf("tunnel %+v", s)
	}

	// A new key, answered once.
	rec := env.mustCfg("POST", "instance=main/vpn/ipsec=ipsec0?action=generate-psk", map[string]any{})
	var out struct {
		PSK string `json:"psk"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !fwconfig.ValidIPsecPSK(out.PSK) {
		t.Fatalf("generate-psk: %v %s", err, rec.Body)
	}
	if doc, _ = builder.Build(env.input(), 2); doc.Instance("main").Interface("ipsec0").IPsec.Peer.PSK != out.PSK {
		t.Errorf("the new key is not the tunnel's")
	}

	// Certificates: this virtual firewall's, and the firewall's CA for
	// the peer's.
	env.mustCfg("POST", "certificates/authority=peer-ca?action=generate", map[string]any{"common-name": "Peer CA", "days": 30})
	env.mustCfg("POST", "instance=main/certificates/certificate=fw?action=generate", map[string]any{"domains": []string{"fw.example.com"}, "key-type": "ec256", "days": 30})
	env.mustIfaceVPN("main", "ipsec0", iface, map[string]any{"underlay": "eth0", "peer": map[string]any{
		"address": "peer.example.org", "remote-id": "CN=peer", "auth": "certificate", "certificate": "fw", "ca": "peer-ca", "start": "passive",
		"remote-ts": []string{"10.1.0.0/16"},
	}})
	doc, err = builder.Build(env.input(), 3)
	if err != nil {
		t.Fatal(err)
	}
	s = doc.Instance("main").Interface("ipsec0").IPsec
	if s.Peer.Auth != fwconfig.IPsecAuthCertificate || s.Peer.Certificate != "fw" || !strings.Contains(s.Peer.CACert, "BEGIN CERTIFICATE") ||
		s.Peer.Start != fwconfig.IPsecStartPassive || s.Peer.PSK != "" || strings.Join(s.Peer.RemoteTS, ",") != "10.1.0.0/16" {
		t.Errorf("certificate tunnel %+v", s.Peer)
	}

	// The interface deleted takes its settings along; an underlay in use
	// can't be deleted.
	if rec := env.cfg("DELETE", "instance=main/interface=eth0", nil); rec.Code/100 == 2 {
		t.Errorf("underlay deleted: %d %s", rec.Code, rec.Body)
	}
	env.mustCfg("DELETE", "instance=main/interface=ipsec0", nil)
	if env.node("instance=main/vpn/ipsec=ipsec0") != nil {
		t.Errorf("the IPsec settings outlived their interface")
	}
}

type ipsecAgent struct{ agentAPI }

func (ipsecAgent) IPsecCA(_ context.Context, instance, iface string) (*agentapi.IPsecCA, error) {
	return &agentapi.IPsecCA{Identity: "vpn.example.com", CA: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"}, nil
}

func (ipsecAgent) ResetIPsec(_ context.Context, req agentapi.IPsecResetRequest) (*agentapi.IPsecResetResponse, error) {
	if req.Instance != "main" || req.Interface != "ipsec1" || req.User != "alice" {
		return nil, errors.New("wrong request")
	}
	return &agentapi.IPsecResetResponse{Ended: 2}, nil
}

func TestIPsecRemoteAccess(t *testing.T) {
	env := newEnv(t)
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return ipsecAgent{}, nil }
	env.host("main")
	env.put("instance=main/interface=eth0", map[string]any{"type": "physical", "enabled": true, "addresses": []string{"192.0.2.1/24"}})
	env.mustCfg("POST", "instance=main/certificates/certificate=vpn?action=generate", map[string]any{"domains": []string{"vpn.example.com"}, "key-type": "ec256", "days": 30})
	env.mustCfg("POST", "certificates/authority=users-ca?action=generate", map[string]any{"common-name": "Users CA", "days": 365})
	alice := env.create("/api/users", map[string]string{"username": "alice", "password": "a long password", "role": "none"})
	env.create("/api/users", map[string]string{"username": "bob", "password": "another long password", "role": "none"})
	env.create("/api/roles", map[string]any{"name": "vpn", "members": []map[string]any{{"user_id": alice, "level": "viewer"}}})

	iface := map[string]any{"type": "ipsec", "enabled": true, "ipv4-mode": "static", "addresses": []string{"10.20.0.1/24", "fd00:20::1/64"}}
	base := map[string]any{"underlay": "eth0", "mode": "remote-access", "server": map[string]any{
		"certificate": "vpn", "password": true, "certificates": true, "client-ca": "users-ca",
		"require-role": true, "role": "vpn", "dns": []string{"10.20.0.1"}, "routes": []string{"192.168.1.0/24"},
	}}
	for what, change := range map[string]struct{ iface, vpn map[string]any }{
		"not the first address": {iface: map[string]any{"addresses": []string{"10.20.0.5/24"}}},
		"no address":            {iface: map[string]any{"addresses": []string{}}},
		"no logins":             {vpn: map[string]any{"server": map[string]any{"certificate": "vpn", "password": false}}},
		"no client ca":          {vpn: map[string]any{"server": map[string]any{"certificate": "vpn", "certificates": true}}},
		"no certificate":        {vpn: map[string]any{"server": map[string]any{"password": true}}},
	} {
		i, v := maps.Clone(iface), maps.Clone(base)
		maps.Copy(i, change.iface)
		maps.Copy(v, change.vpn)
		if rec := env.ifaceVPN("main", "ipsec1", i, v); rec.Code != http.StatusBadRequest {
			t.Errorf("%s accepted: %d %s", what, rec.Code, rec.Body)
		}
	}
	env.mustIfaceVPN("main", "ipsec1", iface, base)

	doc, err := builder.Build(env.input(), 1)
	if err != nil {
		t.Fatal(err)
	}
	s := doc.Instance("main").Interface("ipsec1").IPsec
	x := s.RemoteAccess()
	if x == nil || x.Certificate != "vpn" || !x.Password || !x.Certificates || !strings.Contains(x.ClientCACert, "BEGIN CERTIFICATE") ||
		strings.Join(x.CertUsers, ",") != "alice" || !x.RequireRole || doc.Directory == nil {
		t.Fatalf("server %+v, directory %v", x, doc.Directory)
	}
	if u := x.User("bob"); u == nil || !u.Denied {
		t.Errorf("bob is not denied: %+v", u)
	}

	// A user's certificate: CN=alice, signed by the client CA, as PKCS#12.
	rec := env.do("GET", "/api/config/candidate/instance=main/vpn/ipsec=ipsec1?action=user-certificate&user=alice", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("user-certificate: %d %s", rec.Code, rec.Body)
	}
	var out struct{ Filename, Content, Passphrase string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(out.Content)
	_, cert, cas, err := pkcs12.DecodeChain(raw, out.Passphrase)
	if err != nil || cert.Subject.CommonName != "alice" || strings.Join(cert.DNSNames, ",") != "alice" || len(cas) != 1 || cert.CheckSignatureFrom(cas[0]) != nil || out.Filename != "alice.p12" {
		t.Errorf("pkcs12: %v %+v", err, out.Filename)
	}
	if rec := env.do("GET", "/api/config/candidate/instance=main/vpn/ipsec=ipsec1?action=user-certificate&user=nobody", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown user: %d", rec.Code)
	}

	profile := func(q string) (string, string) {
		t.Helper()
		rec := env.do("GET", "/api/config/candidate/instance=main/vpn/ipsec=ipsec1?action="+q, nil)
		if rec.Code != http.StatusOK {
			return "", rec.Body.String()
		}
		var out struct{ Filename, Content string }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		b, _ := base64.StdEncoding.DecodeString(out.Content)
		return out.Filename, string(b)
	}
	// Password profiles: the server's name and CA, the user, no secret.
	if f, b := profile("client-profile&format=sswan&user=alice"); f != "main-ipsec1.sswan" || !strings.Contains(b, `"addr": "vpn.example.com"`) ||
		!strings.Contains(b, `"eap_id": "alice"`) || !strings.Contains(b, `"cert": "`) {
		t.Errorf("sswan %s: %s", f, b)
	}
	if f, b := profile("client-profile&format=windows"); f != "main-ipsec1.ps1" || !strings.Contains(b, "-ServerAddress 'vpn.example.com'") ||
		!strings.Contains(b, "-TunneledNonEapAuthMethod Pap") || !strings.Contains(b, "Import-Certificate") {
		t.Errorf("windows %s: %s", f, b)
	}
	// Apple's IKEv2 takes a password only by MS-CHAPv2.
	if _, msg := profile("client-profile&format=apple"); !strings.Contains(msg, "MS-CHAPv2") {
		t.Errorf("apple without MS-CHAPv2: %s", msg)
	}
	// A certificate login's profile carries the PKCS#12.
	if f, b := profile("user-certificate&user=alice&format=sswan"); f != "main-ipsec1-alice.sswan" || !strings.Contains(b, `"type": "ikev2-cert"`) || !strings.Contains(b, `"p12": "`) {
		t.Errorf("sswan certificate %s: %s", f, b)
	}
	if f, b := profile("user-certificate&user=alice&format=apple"); f != "main-ipsec1-alice.mobileconfig" || !strings.Contains(b, "<string>Certificate</string>") ||
		!strings.Contains(b, "com.apple.security.pkcs12") || !strings.Contains(b, "<key>LocalIdentifier</key><string>alice</string>") {
		t.Errorf("apple certificate %s: %s", f, b)
	}

	// Ending a user's sessions.
	if rec := env.do("POST", "/api/config/candidate/instance=main/vpn/ipsec=ipsec1?action=reset", map[string]any{"user": "alice"}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ended":2`) {
		t.Errorf("reset: %d %s", rec.Code, rec.Body)
	}
}
