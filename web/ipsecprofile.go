// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"strings"

	"github.com/labstack/echo/v5"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/fwconfig"
)

// Client profiles of a remote-access IPsec tunnel: files a user opens to
// get the VPN set up, for the strongSwan app (.sswan), macOS and iOS
// (.mobileconfig) and Windows (a PowerShell script). A password profile
// holds no secret: the client asks for the password. The proposals are
// the server's defaults that each client offers: AES-256, SHA-256 and
// MODP-2048 for Apple and Windows, whose defaults are weaker.

// ipsecProfile is what a profile says.
type ipsecProfile struct {
	Name     string // the VPN's name on the device
	Server   string // the server's name, its IKE identity
	CA       []byte // DER of the server's private CA; nil: a public one
	User     string // empty: asked
	PKCS12   []byte // a certificate login's (strongSwan only)
	TwoFact  bool   // the code goes after the password
	UUIDSeed string // makes the profile's UUIDs stable, so it replaces itself
}

func profileUUID(seed, part string) string {
	h := sha256.Sum256([]byte(seed + "\x00" + part))
	h[6] = h[6]&0x0f | 0x40 // version 4 layout
	h[8] = h[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// sswanProfile is the strongSwan app's profile: EAP (GTC, asked for the
// password), or a certificate (the PKCS#12, its passphrase asked at
// import; the client's identity its subject, as the server expects).
func sswanProfile(p ipsecProfile) []byte {
	m := map[string]any{
		"uuid": profileUUID(p.UUIDSeed, "sswan"),
		"name": p.Name,
		"type": "ikev2-eap",
		"remote": map[string]any{
			"addr": p.Server,
			"id":   p.Server,
		},
	}
	local := map[string]any{}
	if p.PKCS12 != nil {
		m["type"] = "ikev2-cert"
		local["p12"] = base64.StdEncoding.EncodeToString(p.PKCS12)
		// The server knows the user by this name, not the subject.
		local["id"] = p.User
	} else if p.User != "" {
		local["eap_id"] = p.User
	}
	if len(local) > 0 {
		m["local"] = local
	}
	if p.CA != nil {
		m["remote"].(map[string]any)["cert"] = base64.StdEncoding.EncodeToString(p.CA)
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return append(b, '\n')
}

// appleProfile is a configuration profile with an IKEv2 VPN whose users
// log in with EAP-MSCHAPv2 (Apple's IKEv2 takes no other password
// method), or with the PKCS#12's certificate (its passphrase asked when
// the profile is installed; the identity the user's name, a
// subjectAltName of it), and the server's private CA.
func appleProfile(p ipsecProfile) []byte {
	b := &strings.Builder{}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
`)
	sa := `			<dict>
				<key>EncryptionAlgorithm</key><string>AES-256</string>
				<key>IntegrityAlgorithm</key><string>SHA2-256</string>
				<key>DiffieHellmanGroup</key><integer>14</integer>
			</dict>
`
	fmt.Fprintf(b, `		<dict>
			<key>PayloadType</key><string>com.apple.vpn.managed</string>
			<key>PayloadIdentifier</key><string>%s</string>
			<key>PayloadUUID</key><string>%s</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadDisplayName</key><string>%s</string>
			<key>UserDefinedName</key><string>%s</string>
			<key>VPNType</key><string>IKEv2</string>
			<key>IKEv2</key>
			<dict>
				<key>RemoteAddress</key><string>%s</string>
				<key>RemoteIdentifier</key><string>%s</string>
				<key>LocalIdentifier</key><string>%s</string>
`, "vpn."+xmlText(p.UUIDSeed), profileUUID(p.UUIDSeed, "vpn"), xmlText(p.Name), xmlText(p.Name),
		xmlText(p.Server), xmlText(p.Server), xmlText(p.User))
	if p.PKCS12 != nil {
		fmt.Fprintf(b, "\t\t\t\t<key>AuthenticationMethod</key><string>Certificate</string>\n"+
			"\t\t\t\t<key>PayloadCertificateUUID</key><string>%s</string>\n", profileUUID(p.UUIDSeed, "p12"))
	} else {
		b.WriteString("\t\t\t\t<key>AuthenticationMethod</key><string>None</string>\n" +
			"\t\t\t\t<key>ExtendedAuthEnabled</key><integer>1</integer>\n")
	}
	if p.User != "" && p.PKCS12 == nil {
		fmt.Fprintf(b, "\t\t\t\t<key>AuthName</key><string>%s</string>\n", xmlText(p.User))
	}
	b.WriteString("\t\t\t\t<key>IKESecurityAssociationParameters</key>\n" + sa)
	b.WriteString("\t\t\t\t<key>ChildSecurityAssociationParameters</key>\n" + sa)
	b.WriteString("\t\t\t</dict>\n\t\t</dict>\n")
	if p.PKCS12 != nil {
		fmt.Fprintf(b, `		<dict>
			<key>PayloadType</key><string>com.apple.security.pkcs12</string>
			<key>PayloadIdentifier</key><string>%s</string>
			<key>PayloadUUID</key><string>%s</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadDisplayName</key><string>%s</string>
			<key>PayloadContent</key><data>%s</data>
		</dict>
`, "p12."+xmlText(p.UUIDSeed), profileUUID(p.UUIDSeed, "p12"), xmlText(p.User), base64.StdEncoding.EncodeToString(p.PKCS12))
	}
	if p.CA != nil {
		fmt.Fprintf(b, `		<dict>
			<key>PayloadType</key><string>com.apple.security.root</string>
			<key>PayloadIdentifier</key><string>%s</string>
			<key>PayloadUUID</key><string>%s</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadDisplayName</key><string>%s CA</string>
			<key>PayloadContent</key><data>%s</data>
		</dict>
`, "ca."+xmlText(p.UUIDSeed), profileUUID(p.UUIDSeed, "ca"), xmlText(p.Name), base64.StdEncoding.EncodeToString(p.CA))
	}
	fmt.Fprintf(b, `	</array>
	<key>PayloadType</key><string>Configuration</string>
	<key>PayloadIdentifier</key><string>%s</string>
	<key>PayloadUUID</key><string>%s</string>
	<key>PayloadVersion</key><integer>1</integer>
	<key>PayloadDisplayName</key><string>%s</string>
</dict>
</plist>
`, xmlText(p.UUIDSeed), profileUUID(p.UUIDSeed, "profile"), xmlText(p.Name))
	return []byte(b.String())
}

func xmlText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// windowsProfile is a PowerShell script that adds the VPN for the user who
// runs it: EAP-TTLS with PAP inside (the password asked when connecting),
// the server's private CA trusted first.
func windowsProfile(p ipsecProfile) []byte {
	b := &strings.Builder{}
	fmt.Fprintf(b, "# Adds the IKEv2 VPN %s to %s for this user. Run it in PowerShell.\n", psText(p.Name), psText(p.Server))
	if p.TwoFact {
		b.WriteString("# Log in with your password followed by the code from your authenticator app.\n")
	}
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	if p.CA != nil {
		b.WriteString("# The server's certificate authority (needs an administrator).\n")
		fmt.Fprintf(b, "$ca = Join-Path $env:TEMP 'portitor-vpn-ca.cer'\n[IO.File]::WriteAllBytes($ca, [Convert]::FromBase64String('%s'))\n",
			base64.StdEncoding.EncodeToString(p.CA))
		b.WriteString("Import-Certificate -FilePath $ca -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null\n")
	}
	name, server := psText(p.Name), psText(p.Server)
	b.WriteString("$eap = New-EapConfiguration -Ttls -TunneledNonEapAuthMethod Pap\n")
	fmt.Fprintf(b, "Add-VpnConnection -Name '%s' -ServerAddress '%s' -TunnelType Ikev2 -EncryptionLevel Maximum `\n", name, server)
	b.WriteString("  -AuthenticationMethod Eap -EapConfigXmlStream $eap.EapConfigXmlStream -RememberCredential\n")
	fmt.Fprintf(b, "Set-VpnConnectionIPsecConfiguration -ConnectionName '%s' -AuthenticationTransformConstants GCMAES256 `\n", name)
	b.WriteString("  -CipherTransformConstants GCMAES256 -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 `\n")
	b.WriteString("  -DHGroup Group14 -PfsGroup None -Force\n")
	fmt.Fprintf(b, "Write-Host \"Added the VPN '%s'.\"\n", name)
	return []byte(b.String())
}

// psText is s in a single-quoted PowerShell string.
func psText(s string) string { return strings.ReplaceAll(s, "'", "''") }

// ipsecProfileData is a remote-access tunnel's profile without its
// format's choices: the server's identity and CA from the agent.
func (s *Server) ipsecProfileData(c *echo.Context, a *actionCtx) (ipsecProfile, error) {
	inst, iface := instanceOfPath(a.tree, a.path), a.path[len(a.path)-1].Keys[0]
	ag, _, err := s.instanceAgent(inst)
	if err != nil {
		return ipsecProfile{}, agentError(c, err)
	}
	ca, err := ag.IPsecCA(c.Request().Context(), inst, iface)
	if err != nil {
		return ipsecProfile{}, errJSON(c, http.StatusBadRequest, "the server's certificate: "+err.Error()+" (commit first, and wait for the certificate)")
	}
	if ca.Identity == "" || !fwconfig.ValidIPsecID(ca.Identity) || strings.HasPrefix(ca.Identity, "CN=") {
		return ipsecProfile{}, errJSON(c, http.StatusBadRequest, "the server's certificate has no DNS name, which clients connect to and check it by")
	}
	p := ipsecProfile{Name: inst + " " + iface, Server: ca.Identity, UUIDSeed: "portitor." + ca.Identity + "." + iface}
	if blk, _ := pem.Decode([]byte(ca.CA)); blk != nil {
		p.CA = blk.Bytes
	}
	return p, nil
}

// ipsecClientProfile answers a password profile (?format=sswan, apple or
// windows; ?user= fills in the user name).
func ipsecClientProfile(s *Server, c *echo.Context, a *actionCtx) error {
	server := a.entry.NodeAt("server")
	if a.entry.Leaf("mode") != fwconfig.IPsecRemoteAccess || server == nil || server.Leaf("password") != "true" {
		return errJSON(c, http.StatusBadRequest, "not a remote-access tunnel with password logins")
	}
	user := c.QueryParam("user")
	if user != "" && !fwconfig.ValidVPNUser(user) {
		return errJSON(c, http.StatusBadRequest, "user: a user name")
	}
	format := c.QueryParam("format")
	if format == "apple" && server.Leaf("mschapv2") != "true" {
		return errJSON(c, http.StatusBadRequest, "macOS and iOS log in with a password only by MS-CHAPv2 (Active Directory users): turn on MS-CHAPv2, or use certificates")
	}
	p, err := s.ipsecProfileData(c, a)
	if err != nil {
		return err
	}
	p.User = user
	p.TwoFact = server.Leaf("two-factor") != "" && server.Leaf("two-factor") != fwconfig.VPNTwoFactorOff
	var content []byte
	var filename, ctype string
	base := strings.ReplaceAll(p.Name, " ", "-")
	switch format {
	case "sswan":
		content, filename, ctype = sswanProfile(p), base+".sswan", "application/vnd.strongswan.profile"
	case "apple":
		content, filename, ctype = appleProfile(p), base+".mobileconfig", "application/x-apple-aspen-config"
	case "windows":
		content, filename, ctype = windowsProfile(p), base+".ps1", "text/plain"
	default:
		return errJSON(c, http.StatusBadRequest, "format: sswan, apple or windows")
	}
	return c.JSON(http.StatusOK, map[string]string{
		"filename": filename, "content_type": ctype, "content": base64.StdEncoding.EncodeToString(content),
	})
}

// instanceOfPath is the name of the instance a path is in: a virtual
// firewall's, or the host's.
func instanceOfPath(t *datastore.Tree, p datastore.Path) string {
	if len(p) > 0 && p[0].Name == datastore.VFList && len(p[0].Keys) == 1 {
		return p[0].Keys[0]
	}
	return hostName(t)
}

// randomPassphrase is a passphrase for a PKCS#12 file.
func randomPassphrase() (string, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
