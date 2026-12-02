// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/acme"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/ldapauth"
)

func TestPlanIPsecDevice(t *testing.T) {
	want := []fwconfig.Interface{{Name: "ipsec0", Kind: fwconfig.KindIPsec, Enabled: true,
		IPsec: &fwconfig.IPsec{Underlay: "eth0", IfID: 42}}}
	cmds := planCreate("fw-main", want, map[string]ipLink{})
	if len(cmds) != 1 || strings.Join(cmds[0].Args, " ") != "link add name ipsec0 type xfrm dev eth0 if_id 42" || cmds[0].Netns != "fw-main" {
		t.Fatalf("create: %+v", cmds)
	}
	// As ip -j -d link shows it.
	var have ipLink
	if err := json.Unmarshal([]byte(`{"ifname":"ipsec0","link":"eth0","mtu":1500,"linkinfo":{"info_kind":"xfrm","info_data":{"if_id":"0x2a"}}}`), &have); err != nil {
		t.Fatal(err)
	}
	if cmds := planCreate("fw-main", want, map[string]ipLink{"ipsec0": have}); len(cmds) != 0 {
		t.Errorf("same device recreated: %+v", cmds)
	}
	for _, change := range []func(s *fwconfig.IPsec){
		func(s *fwconfig.IPsec) { s.IfID = 43 },
		func(s *fwconfig.IPsec) { s.Underlay = "eth1" },
	} {
		s := *want[0].IPsec
		change(&s)
		w := []fwconfig.Interface{want[0]}
		w[0].IPsec = &s
		cmds := planCreate("fw-main", w, map[string]ipLink{"ipsec0": have})
		if len(cmds) != 2 || cmds[0].Args[1] != "del" {
			t.Errorf("changed device not recreated: %+v", cmds)
		}
	}
	// Its MTU, 1400 unless set.
	set := planLinkSettings("fw-main", want, map[string]ipLink{"ipsec0": have})
	if !slices.ContainsFunc(set, func(c command) bool { return strings.Join(c.Args, " ") == "link set dev ipsec0 mtu 1400" }) {
		t.Errorf("mtu: %+v", set)
	}
}

func TestIPsecSAAllowed(t *testing.T) {
	ra := &fwconfig.Interface{Name: "ipsec1", Kind: fwconfig.KindIPsec, Enabled: true, IPsec: &fwconfig.IPsec{
		Mode: fwconfig.IPsecRemoteAccess, Server: &fwconfig.IPsecServer{Password: true, Certificates: true, CertUsers: []string{"alice"},
			VPNLogin: fwconfig.VPNLogin{Users: []fwconfig.VPNUser{{Name: "carol", Denied: true}, {Name: "dave", LDAP: true}}}}}}
	s2s := &fwconfig.Interface{Name: "ipsec0", Kind: fwconfig.KindIPsec, Enabled: true, IPsec: &fwconfig.IPsec{}}
	tunnels := []*fwconfig.Interface{s2s, ra}
	for _, c := range []struct {
		conn, user string
		want       bool
	}{
		{"ipsec0", "", true},
		{"gone", "", false},
		{"ipsec1", "dave", true},
		{"ipsec1", "erin", true}, // a directory user not copied in yet
		{"ipsec1", "carol", false},
		{"ipsec1-cert0", "alice", true},
		{"ipsec1-cert3", "bob", false},
	} {
		if got := ipsecSAAllowed(tunnels, c.conn, c.user); got != c.want {
			t.Errorf("%s %s: %v", c.conn, c.user, got)
		}
	}
	if got := ipsecTunnelOf(tunnels, "ipsec1-cert0"); got != "ipsec1" {
		t.Errorf("tunnel of a certificate connection: %s", got)
	}
}

func TestViciMessage(t *testing.T) {
	child := newViciMsg()
	child.set("uniqueid", "3")
	child.set("state", "INSTALLED")
	child.set("encr-alg", "AES_GCM_16")
	child.set("encr-keysize", "256")
	child.set("bytes-in", "1500")
	child.set("packets-out", "7")
	child.set("local-ts", []string{"0.0.0.0/0", "::/0"})
	child.set("remote-ts", []string{"10.1.0.0/16"})
	children := newViciMsg()
	children.set("ipsec0-3", child)
	sa := newViciMsg()
	sa.set("uniqueid", "2")
	sa.set("state", "ESTABLISHED")
	sa.set("remote-host", "198.51.100.20")
	sa.set("established", "42")
	sa.set("encr-alg", "AES_GCM_16")
	sa.set("encr-keysize", "256")
	sa.set("prf-alg", "PRF_HMAC_SHA2_384")
	sa.set("dh-group", "ECP_384")
	sa.set("child-sas", children)
	ev := newViciMsg()
	ev.set("ipsec0", sa)

	got, err := decodeVici(ev.encode(nil))
	if err != nil {
		t.Fatal(err)
	}
	x := ipsecSA("ipsec0", got.section("ipsec0"))
	if x.ID != "2" || x.State != "ESTABLISHED" || x.RemoteHost != "198.51.100.20" || x.Established != 42 ||
		x.Algorithms != "AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384" || len(x.Children) != 1 {
		t.Fatalf("sa %+v", x)
	}
	c := x.Children[0]
	if c.ID != "3" || c.BytesIn != 1500 || c.PacketsOut != 7 || c.Algorithm != "AES_GCM_16-256" ||
		!slices.Equal(c.LocalTS, []string{"0.0.0.0/0", "::/0"}) || !slices.Equal(c.RemoteTS, []string{"10.1.0.0/16"}) {
		t.Errorf("child %+v", c)
	}
	for _, bad := range [][]byte{{viciSectionEnd}, {viciKeyValue, 5, 'a'}, {viciListStart, 1, 'l', viciKeyValue}, {9}} {
		if _, err := decodeVici(bad); err == nil {
			t.Errorf("%v decoded", bad)
		}
	}
}

func TestSplitCode(t *testing.T) {
	for _, c := range []struct{ in, password, code string }{
		{"secret123456", "secret", "123456"},
		{"123456", "123456", ""},
		{"secret12345x", "secret12345x", ""},
		{"pw 1234567", "pw 1", "234567"},
	} {
		if p, code := splitCode(c.in); p != c.password || code != c.code {
			t.Errorf("%q: %q %q", c.in, p, code)
		}
	}
}

func TestLoginMSCHAPv2(t *testing.T) {
	a := newVPNAuth()
	a.failDelay = 0
	a.mschapAuth = func(_ context.Context, _ fwconfig.LDAPServer, user string, _, _ []byte) ([]byte, error) {
		if user == "wrong" {
			return nil, ldapauth.ErrBadCredentials
		}
		return bytes.Repeat([]byte{1}, 16), nil
	}
	a.ldapLookup = func(_ context.Context, _ fwconfig.LDAPServer, user string) (*ldapauth.UserInfo, error) {
		g := []string{"CN=Staff,DC=example,DC=com"}
		if user == "vpnuser" {
			g = append(g, "CN=VPN,DC=example,DC=com")
		}
		return &ldapauth.UserInfo{DN: "CN=" + user, Groups: g}, nil
	}
	ad := fwconfig.LDAPServer{Name: "dc", ServerType: "ad", MachineAccount: "FW1$", MachinePassword: "x"}
	login := fwconfig.VPNLogin{RequireRole: true, RoleGroups: []string{"CN=VPN,DC=example,DC=com"},
		Users: []fwconfig.VPNUser{{Name: "local", Hash: "$2a$..."}, {Name: "member", LDAP: true}, {Name: "otp", LDAP: true, TOTP: "X"}}}
	for _, c := range []struct {
		user string
		dir  []fwconfig.LDAPServer
		ok   bool
	}{
		{"member", []fwconfig.LDAPServer{ad}, true},  // a member of the role
		{"vpnuser", []fwconfig.LDAPServer{ad}, true}, // by the role's group, not copied in yet
		{"staff", []fwconfig.LDAPServer{ad}, false},  // not in the role's group
		{"local", []fwconfig.LDAPServer{ad}, false},  // no NT hash
		{"otp", []fwconfig.LDAPServer{ad}, false},    // two-factor applies
		{"wrong", []fwconfig.LDAPServer{ad}, false},  // the DC says no
		{"member", []fwconfig.LDAPServer{{Name: "ldap", ServerType: "generic"}}, false},
	} {
		_, _, err := a.loginMSCHAPv2(t.Context(), login, c.dir, c.user, make([]byte, 8), make([]byte, 24))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.user, err)
		}
	}
	if got := a.logins.After(0); len(got) != 2 || got[0].User != "vpnuser" {
		t.Errorf("directory logins to copy: %+v", got)
	}
}

// countRunner counts the commands it is given.
type countRunner struct{ n int }

func (r *countRunner) RunInput(ctx context.Context, netns string, _ []byte, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, netns, name, args...)
}
func (r *countRunner) Run(context.Context, string, string, ...string) ([]byte, error) {
	r.n++
	return nil, nil
}

// A certificate renewed on disk is loaded into charon once.
func TestCheckIPsecCerts(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) {
		for _, f := range []string{acme.FullChainFile, acme.PrivKeyFile} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("one")
	r := &countRunner{}
	a := &Agent{run: r, ipsecCerts: map[string]ipsecCertWatch{"main": {dirs: []string{dir}, sum: dirsSum([]string{dir})}}}
	a.checkIPsecCerts(t.Context())
	if r.n != 0 {
		t.Fatalf("unchanged: %d loads", r.n)
	}
	write("two")
	a.checkIPsecCerts(t.Context())
	a.checkIPsecCerts(t.Context())
	if r.n != 1 {
		t.Fatalf("renewed: %d loads", r.n)
	}
}
