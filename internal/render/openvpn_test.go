// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/fwconfig"
)

func TestOpenVPNConf(t *testing.T) {
	doc := fwconfig.SampleDocument()
	exp := doc.Expand()
	in := &exp.Instances[0]
	p := DefaultPaths()

	udp := OpenVPNConf(in, in.Interface("ovpn0"), p)
	for _, want := range []string{
		"dev ovpn0\ndev-type tun\nproto udp6\nport 1194\n",
		"ifconfig-noexec\n",
		"ifconfig 10.8.0.1 255.255.255.0\nifconfig-pool 10.8.0.2 10.8.0.254 255.255.255.0\npush \"route-gateway 10.8.0.1\"\n",
		"ifconfig-ipv6 fd00:8::1/64 fd00:8::\nifconfig-ipv6-pool fd00:8::2/64\n",
		"push \"route 10.9.0.0 255.255.255.0\"\npush \"route-ipv6 fd00:9::/64\"\npush \"route 192.168.1.0 255.255.255.0\"\npush \"route-ipv6 fd00:1::/64\"\n",
		"push \"dhcp-option DNS 10.8.0.1\"\npush \"dhcp-option DOMAIN home.arpa\"\n",
		"explicit-exit-notify 1\n",
		"cert /var/lib/portitor/certificates/main/www/fullchain.pem\nkey /var/lib/portitor/certificates/main/www/privkey.pem\n",
		"verify-client-cert none\nusername-as-common-name\n",
		"management /run/portitor/openvpn/main/ovpn0.sock unix\nmanagement-client-auth\n",
		"<tls-crypt>\n" + fwconfig.SampleTLSCrypt + "</tls-crypt>\n",
	} {
		if !strings.Contains(udp, want) {
			t.Errorf("udp: missing %q in\n%s", want, udp)
		}
	}
	tcp := OpenVPNConf(in, in.Interface("ovt-ovpn0"), p)
	for _, want := range []string{
		"dev ovt-ovpn0\ndev-type tun\nproto tcp6-server\n",
		"ifconfig 10.9.0.1 255.255.255.0\nifconfig-pool 10.9.0.2 10.9.0.254 255.255.255.0\n",
		"ifconfig-ipv6-pool fd00:9::2/64\n",
		"push \"route 10.8.0.0 255.255.255.0\"\npush \"route-ipv6 fd00:8::/64\"\n",
		"management /run/portitor/openvpn/main/ovt-ovpn0.sock unix\n",
	} {
		if !strings.Contains(tcp, want) {
			t.Errorf("tcp: missing %q in\n%s", want, tcp)
		}
	}
	if strings.Contains(tcp, "explicit-exit-notify") {
		t.Errorf("tcp: explicit-exit-notify")
	}

	// The port on the listen interface, both protocols; a rule for the
	// interface (its DNS, its zone) takes the TCP device too.
	nft := Nftables(in, nil, p)
	if !strings.Contains(nft, `iifname "eth0" meta l4proto { tcp, udp } th dport 1194 accept comment "auto: openvpn ovpn0"`) {
		t.Errorf("no openvpn rule in\n%s", grepLines(nft, "1194"))
	}

	b, err := Render(doc, Options{Paths: p})
	if err != nil {
		t.Fatal(err)
	}
	f := p.Files(in)
	for _, path := range []string{f.OpenVPNConf("ovpn0"), f.OpenVPNConf("ovt-ovpn0")} {
		file := b.File(path)
		if file == nil || !file.Secret || file.Mode != 0o600 {
			t.Fatalf("%s: %+v", path, file)
		}
	}
	if !strings.Contains(OpenVPNConf(in, in.Interface("ovt-ovpn0"), p), "management "+f.OpenVPNSocket("ovt-ovpn0")+" unix") {
		t.Error("TCP device's management socket not its own")
	}
	// A virtual firewall's unit gets its paths from the drop-in.
	if !in.Default {
		u := DefaultUnits().OpenVPN(in, "ovpn0")
		di := b.File(p.OpenVPNDropIn(u))
		if di == nil || !strings.Contains(di.Content, "--config "+f.OpenVPNConf("ovpn0")) ||
			!strings.Contains(di.Content, "BindPaths="+f.OpenVPNRun) {
			t.Fatalf("drop-in of %s: %+v", u, di)
		}
	} else {
		for _, file := range b.Files {
			if strings.HasPrefix(file.Path, p.SystemdRunDir) {
				t.Errorf("the default instance's OpenVPN gets a drop-in: %s", file.Path)
			}
		}
	}
	for _, file := range b.Redacted() {
		if strings.Contains(file.Content, "00112233445566778899aabbccddeeff") {
			t.Errorf("%s: tls-crypt key not redacted", file.Path)
		}
	}

	// Full tunnel without IPv6 in it blocks IPv6.
	o := in.Interface("ovpn0")
	o.Addresses = []string{"10.8.0.1/24"}
	o.OpenVPN.RedirectGateway = true
	if c := OpenVPNConf(in, o, p); !strings.Contains(c, "push \"redirect-gateway def1 bypass-dhcp\"\npush \"block-ipv6\"\n") || strings.Contains(c, "ifconfig-ipv6") {
		t.Errorf("redirect:\n%s", c)
	}
}

func grepLines(s, sub string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func TestOpenVPNDropIn(t *testing.T) {
	p := DefaultPaths()
	in := &fwconfig.Instance{Name: "guest"}
	u := DefaultUnits().OpenVPN(in, "ovt-ovpn1")
	if u != "portitor-openvpn@guest-ovt-ovpn1.service" {
		t.Fatalf("unit %s", u)
	}
	if got := p.OpenVPNDropIn(u); got != "/run/systemd/system/portitor-openvpn@guest-ovt-ovpn1.service.d/portitor.conf" {
		t.Errorf("drop-in path %s", got)
	}
	c := OpenVPNDropIn(in, "ovt-ovpn1", p)
	for _, want := range []string{
		"ExecStart=/usr/bin/portitor-agent netns-exec --state-dir=/var/lib/portitor guest -- /usr/sbin/openvpn --suppress-timestamps --config /etc/portitor/instances/guest/openvpn/ovt-ovpn1.conf\n",
		"BindReadOnlyPaths=/etc/portitor/instances/guest\n",
		"BindReadOnlyPaths=/var/lib/portitor/instances/guest\n",
		"BindReadOnlyPaths=-/var/lib/portitor/certificates/guest\n",
		"BindPaths=/run/portitor/openvpn/guest\n",
	} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in\n%s", want, c)
		}
	}
	if !Generated([]byte(c)) {
		t.Error("not marked generated")
	}
	if d := DefaultUnits().OpenVPN(&fwconfig.Instance{Name: "main", Default: true}, "ovpn0"); d != "openvpn-server@portitor-ovpn-ovpn0.service" {
		t.Errorf("default unit %s", d)
	}
	f := p.Files(in)
	if f.OpenVPNConfDevice("ovpn1.conf") != "ovpn1" || f.OpenVPNConfDevice("x.txt") != "" {
		t.Error("OpenVPNConfDevice")
	}
}
