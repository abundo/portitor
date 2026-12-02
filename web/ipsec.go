// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/labstack/echo/v5"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/abundo/portitor/internal/acme"
	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
)

// handleAgentIPsec passes on the IPsec tunnels' SAs of every firewall, of
// the virtual firewalls the user may read.
func (s *Server) handleAgentIPsec(c *echo.Context) error {
	o, err := fromAll(c.Request().Context(), s, agentAPI.IPsec, func(into, from *agentapi.IPsecResponse) { into.Instances = append(into.Instances, from.Instances...) })
	if err != nil {
		return agentError(c, err)
	}
	names, err := s.readableInstanceNames(c)
	if err != nil {
		return err
	}
	if names != nil {
		o.Instances = slices.DeleteFunc(o.Instances, func(x agentapi.IPsecInstance) bool { return !names[x.Instance] })
	}
	return c.JSON(http.StatusOK, o)
}

// ipsecUserCertificate makes a certificate for a user of a remote-access
// tunnel (?user=, ?days=): subject CN=<user> and the user's name as a
// subjectAltName (an e-mail address with @, else a DNS name), which is the
// client's IKE identity (Apple's client can't send a DN), signed by the tunnel's client
// CA, answered once as PKCS#12 (base64) with a random passphrase, for the
// clients' import; with ?format=sswan inside a strongSwan app profile. It is kept nowhere: a user removed, or outside the
// required role, can't log in with it any more. Global admins only: it is
// signed by the firewall's CA.
func ipsecUserCertificate(s *Server, c *echo.Context, a *actionCtx) error {
	if !currentAccess(c).isAdmin() {
		return errJSON(c, http.StatusForbidden, "signed by the firewall's certificate authority: global admins only")
	}
	user := c.QueryParam("user")
	if !fwconfig.ValidVPNUser(user) || a.tree.Root.EntryAt("aaa/user", []string{user}) == nil {
		return errJSON(c, http.StatusBadRequest, "user: one of the firewall's users")
	}
	server := a.entry.NodeAt("server")
	if a.entry.Leaf("mode") != fwconfig.IPsecRemoteAccess || server == nil || server.Leaf("certificates") != "true" {
		return errJSON(c, http.StatusBadRequest, "not a remote-access tunnel with certificate logins")
	}
	ca := firewallCA(a.tree, server.Leaf("client-ca"))
	if ca == nil {
		return errJSON(c, http.StatusBadRequest, "client-ca: choose one of the firewall's certificate authorities, with its key")
	}
	days := 365
	if d := c.QueryParam("days"); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || n < 1 || n > 3650 {
			return errJSON(c, http.StatusBadRequest, "days: 1-3650")
		}
		days = n
	}
	chain, key, err := acme.MakeCertificate(acme.CertRequest{CommonName: user, Names: []string{user}, KeyType: "ec256", Days: days, Client: true,
		IssuerChain: ca.Leaf("full-chain"), IssuerKey: ca.Leaf("priv-key")})
	if err != nil {
		return errJSON(c, http.StatusBadRequest, err.Error())
	}
	format := c.QueryParam("format")
	if format != "" && format != "p12" && format != "sswan" && format != "apple" {
		return errJSON(c, http.StatusBadRequest, "format: p12, sswan or apple")
	}
	var prof ipsecProfile
	if format == "sswan" || format == "apple" {
		// Before the certificate is made: it may refuse.
		if prof, err = s.ipsecProfileData(c, a); err != nil {
			return err
		}
	}
	p12, pass, err := userPKCS12(chain, key)
	if err != nil {
		return err
	}
	out := map[string]string{"filename": user + ".p12", "content_type": "application/x-pkcs12",
		"content": base64.StdEncoding.EncodeToString(p12), "passphrase": pass}
	prof.PKCS12, prof.User, prof.UUIDSeed = p12, user, prof.UUIDSeed+"."+user
	base := strings.ReplaceAll(prof.Name, " ", "-") + "-" + user
	switch format {
	case "sswan":
		out["filename"], out["content_type"] = base+".sswan", "application/vnd.strongswan.profile"
		out["content"] = base64.StdEncoding.EncodeToString(sswanProfile(prof))
	case "apple":
		out["filename"], out["content_type"] = base+".mobileconfig", "application/x-apple-aspen-config"
		out["content"] = base64.StdEncoding.EncodeToString(appleProfile(prof))
	}
	return c.JSON(http.StatusOK, out)
}

// userPKCS12 is a certificate, its CA and key as PKCS#12, encrypted with a
// new random passphrase (the modern encoding: AES-256 and PBKDF2).
func userPKCS12(chain, key string) ([]byte, string, error) {
	var certs []*x509.Certificate
	rest := []byte(chain)
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, "", err
		}
		certs = append(certs, c)
	}
	kb, _ := pem.Decode([]byte(key))
	if len(certs) == 0 || kb == nil {
		return nil, "", errors.New("no certificate or key")
	}
	k, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, "", err
	}
	pass, err := randomPassphrase()
	if err != nil {
		return nil, "", err
	}
	out, err := pkcs12.Modern.Encode(k, certs[0], certs[1:], pass)
	return out, pass, err
}

// ipsecReset ends a tunnel's SAs ({"user": ...}: a remote-access user's),
// on the instance's firewall and its cluster secondary: the active one has
// them. It answers how many IKE SAs ended.
func ipsecReset(s *Server, c *echo.Context, a *actionCtx) error {
	var req struct {
		User string `json:"user"`
	}
	if len(bytes.TrimSpace(a.body)) > 0 {
		if err := json.Unmarshal(a.body, &req); err != nil {
			return errJSON(c, http.StatusBadRequest, "the body: "+err.Error())
		}
	}
	if req.User != "" && !fwconfig.ValidVPNUser(req.User) {
		return errJSON(c, http.StatusBadRequest, "user: a user name")
	}
	inst, iface := instanceOfPath(a.tree, a.path), a.path[len(a.path)-1].Keys[0]
	in, err := s.instanceNamed(c.Request().Context(), inst)
	if err != nil || in == nil {
		return errJSON(c, http.StatusNotFound, "not found")
	}
	ids := []uint{in.FirewallID}
	secondaries, err := s.secondariesOf(in.FirewallID)
	if err != nil {
		return err
	}
	for _, fw := range secondaries {
		ids = append(ids, fw.ID)
	}
	ended, asked := 0, 0
	var errs []error
	for _, id := range ids {
		ag, _, err := s.firewallAgent(id)
		if err == nil {
			var out *agentapi.IPsecResetResponse
			if out, err = ag.ResetIPsec(c.Request().Context(), agentapi.IPsecResetRequest{Instance: inst, Interface: iface, User: req.User}); err == nil {
				ended += out.Ended
				asked++
				continue
			}
		}
		errs = append(errs, err)
	}
	if asked == 0 {
		return agentError(c, errors.Join(errs...))
	}
	return c.JSON(http.StatusOK, map[string]int{"ended": ended})
}
