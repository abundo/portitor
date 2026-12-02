// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"log/slog"

	"github.com/abundo/portitor/internal/acme"
	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

// IPsec: each instance with an enabled ipsec interface runs charon
// (portitor-strongswan@<instance>, the default instance's too), which the
// agent loads with swanctl over its VICI socket. The xfrm devices are the
// agent's like any interface (netstate.go); charon installs no routes.

// applyIPsec starts, reloads or stops the instance's charon. A changed
// strongswan.conf restarts it; a changed swanctl.conf (or a peer's CA) is
// loaded in place (swanctl --load-all), which keeps the SAs of the
// tunnels that didn't change. The SAs of tunnels taken out are ended.
func (a *Agent) applyIPsec(ctx context.Context, in *fwconfig.Instance, files render.InstanceFiles, changed map[string]bool) error {
	unit := a.cfg.Units.StrongSwan(in)
	tunnels := in.IPsecTunnels()
	if len(tunnels) == 0 {
		a.disable(ctx, unit)
		if !a.cfg.DryRun {
			// swanctl.conf holds the pre-shared keys.
			removeGenerated(files.Swanctl, files.StrongSwan)
			_ = os.RemoveAll(filepath.Join(filepath.Dir(files.Swanctl), "private"))
			if cas, err := filepath.Glob(filepath.Join(filepath.Dir(files.Swanctl), "ca-*.pem")); err == nil {
				for _, f := range cas {
					_ = os.Remove(f)
				}
			}
		}
		return nil
	}
	if !a.cfg.DryRun {
		// The VICI socket's directory, which the unit mounts.
		if err := os.MkdirAll(files.StrongSwanRun, 0o700); err != nil {
			return err
		}
	}
	active, _ := a.run.Run(ctx, "", "systemctl", "is-active", unit)
	running := strings.TrimSpace(string(active)) == "active"
	switch {
	case !running:
		// Type=notify: started once charon's plugins (VICI) are loaded.
		if err := a.do(ctx, command{Name: "systemctl", Args: []string{"enable", "--now", unit}}); err != nil {
			return err
		}
	case changed[files.StrongSwan]:
		if err := a.do(ctx, command{Name: "systemctl", Args: []string{"restart", unit}}); err != nil {
			return err
		}
	}
	if !a.cfg.DryRun {
		if err := a.linkIPsecKeys(in, files); err != nil {
			return err
		}
	}
	// Every commit: the certificates and keys change without the config
	// (an ACME certificate issued or renewed since), and the connections
	// hold their certificates. Loading in place keeps the SAs; --clear drops
	// the credentials loaded before.
	if err := a.do(ctx, swanctl(files, "--load-all", "--clear", "--file", files.Swanctl)); err != nil {
		return err
	}
	if a.ipsecCerts != nil {
		a.ipsecCerts[in.Name] = ipsecCertWatch{files: files, dirs: a.ipsecCertDirs(in), sum: a.ipsecCertSum(in)}
	}
	// Also when only who may log in changed, which swanctl.conf may not show.
	return a.endStaleIPsec(ctx, files, tunnels)
}

// ipsecCertWatch is an instance's IPsec certificates as charon has them:
// their directories, and a hash of their files.
type ipsecCertWatch struct {
	files render.InstanceFiles
	dirs  []string
	sum   string
}

func (a *Agent) ipsecCertDirs(in *fwconfig.Instance) []string {
	var dirs []string
	for _, name := range render.IPsecKeyCertificates(in) {
		dirs = append(dirs, a.cfg.Paths.CertificateDir(in.Name, name))
	}
	return dirs
}

func (a *Agent) ipsecCertSum(in *fwconfig.Instance) string { return dirsSum(a.ipsecCertDirs(in)) }

// dirsSum is a hash of the stored certificates in dirs.
func dirsSum(dirs []string) string {
	var b strings.Builder
	for _, d := range dirs {
		b.WriteString(certSum(d))
		b.WriteByte(0)
	}
	return b.String()
}

// ipsecCertLoop loads the certificates into charon again when one changes
// on disk outside a commit: renewed by ACME, or copied from the HA peer.
// --load-all keeps the SAs; the next IKE authentication uses the new one.
// --clear drops the old one, which charon would otherwise still have for
// the same identity.
func (a *Agent) ipsecCertLoop(ctx context.Context) {
	for sleepCtx(ctx, ovpnCertCheck) {
		a.checkIPsecCerts(ctx)
	}
}

func (a *Agent) checkIPsecCerts(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for name, w := range a.ipsecCerts {
		sum := dirsSum(w.dirs)
		if sum == w.sum {
			continue
		}
		slog.Info("ipsec: certificate changed, loading it", "instance", name)
		if err := a.do(ctx, swanctl(w.files, "--load-all", "--clear", "--file", w.files.Swanctl)); err != nil {
			slog.Warn("ipsec: load certificate", "instance", name, "err", err)
			continue
		}
		w.sum = sum
		a.ipsecCerts[name] = w
	}
}

// linkIPsecKeys links the keys of the tunnels' certificates into swanctl's
// private directory beside swanctl.conf, where --load-all loads them: the
// certificates are the agent's (written as they are issued or imported), so
// a renewal is seen by the next load.
func (a *Agent) linkIPsecKeys(in *fwconfig.Instance, files render.InstanceFiles) error {
	dir := filepath.Join(filepath.Dir(files.Swanctl), "private")
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, name := range render.IPsecKeyCertificates(in) {
		key := filepath.Join(a.cfg.Paths.CertificateDir(in.Name, name), acme.PrivKeyFile)
		if err := os.Symlink(key, filepath.Join(dir, name+".pem")); err != nil {
			return err
		}
	}
	return nil
}

// swanctl is a swanctl command to the instance's charon.
func swanctl(files render.InstanceFiles, args ...string) command {
	return command{Name: "swanctl", Args: append(args, "--uri", "unix://"+files.StrongSwanVICI())}
}

// endStaleIPsec ends the IKE SAs whose connection is no longer loaded
// (unloading a connection leaves them up), and the remote-access sessions of
// users who may no longer log in: listed and denied, or with a certificate
// no longer allowed.
func (a *Agent) endStaleIPsec(ctx context.Context, files render.InstanceFiles, tunnels []*fwconfig.Interface) error {
	_, err := a.endIPsec(ctx, files, func(conn, user string) bool { return !ipsecSAAllowed(tunnels, conn, user) })
	return err
}

// endIPsec ends the IKE SAs (with their child SAs) that end says to, by
// their connection and user, and returns how many.
func (a *Agent) endIPsec(ctx context.Context, files render.InstanceFiles, end func(conn, user string) bool) (int, error) {
	if a.cfg.DryRun {
		return 0, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	v, err := dialVici(cctx, files.StrongSwanVICI())
	if err != nil {
		return 0, err
	}
	defer v.Close()
	type sa struct{ id, conn, user string }
	var sas []sa
	if _, err := v.command("list-sas", nil, "list-sa", func(m *viciMsg) {
		for _, name := range m.keys {
			if x := m.section(name); x != nil {
				sas = append(sas, sa{x.str("uniqueid"), name, ipsecUser(x)})
			}
		}
	}); err != nil {
		return 0, err
	}
	n := 0
	for _, s := range sas {
		if !end(s.conn, s.user) {
			continue
		}
		req := newViciMsg()
		req.set("ike-id", s.id)
		req.set("force", "yes")
		req.set("timeout", "-1")
		if _, err := v.command("terminate", req, "", nil); err != nil {
			return n, err
		}
		n++
		slog.Info("ipsec: ended", "connection", s.conn, "user", s.user)
	}
	return n, nil
}

// ipsecSAAllowed reports whether an IKE SA of connection conn (of user, a
// remote-access client's) may stay up.
func ipsecSAAllowed(tunnels []*fwconfig.Interface, conn, user string) bool {
	name := ipsecTunnelOf(tunnels, conn)
	i := slices.IndexFunc(tunnels, func(ifc *fwconfig.Interface) bool { return ifc.Name == name })
	if i < 0 {
		return false
	}
	x := tunnels[i].IPsec.RemoteAccess()
	switch {
	case x == nil || user == "":
		return true
	case conn != name:
		return x.Certificates && slices.Contains(x.CertUsers, user)
	default:
		u := x.User(user)
		return x.Password && (u == nil || !u.Denied)
	}
}

// removeGenerated removes the files that are ours (render.Generated).
func removeGenerated(paths ...string) {
	for _, p := range paths {
		if c, err := os.ReadFile(p); err == nil && render.Generated(c) {
			_ = os.Remove(p)
		}
	}
}

// IPsec is the state of the instances' tunnels, asked of each charon.
func (a *Agent) IPsec(ctx context.Context) *agentapi.IPsecResponse {
	resp := &agentapi.IPsecResponse{Instances: []agentapi.IPsecInstance{}}
	a.mu.Lock()
	doc := a.applied
	a.mu.Unlock()
	if doc == nil {
		return resp
	}
	for i := range doc.Instances {
		in := &doc.Instances[i]
		if len(in.IPsecTunnels()) == 0 {
			continue
		}
		x := agentapi.IPsecInstance{Instance: in.Name, SAs: []agentapi.IPsecSA{}}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		sas, err := listSAs(cctx, a.cfg.Paths.Files(in).StrongSwanVICI())
		cancel()
		if err != nil {
			x.Error = err.Error()
		} else {
			for i := range sas {
				sas[i].Interface = ipsecTunnelOf(in.IPsecTunnels(), sas[i].Interface)
			}
			x.SAs = sas
		}
		resp.Instances = append(resp.Instances, x)
	}
	return resp
}

// listSAs asks a charon for its IKE SAs (VICI list-sas).
func listSAs(ctx context.Context, socket string) ([]agentapi.IPsecSA, error) {
	v, err := dialVici(ctx, socket)
	if err != nil {
		return nil, err
	}
	defer v.Close()
	var out []agentapi.IPsecSA
	_, err = v.command("list-sas", nil, "list-sa", func(m *viciMsg) {
		for _, name := range m.keys {
			if sa := m.section(name); sa != nil {
				out = append(out, ipsecSA(name, sa))
			}
		}
	})
	return out, err
}

// ipsecSA is a list-sa event's IKE SA.
func ipsecSA(name string, m *viciMsg) agentapi.IPsecSA {
	sa := agentapi.IPsecSA{ID: m.str("uniqueid"), Interface: name, State: m.str("state"),
		LocalHost: m.str("local-host"), LocalID: m.str("local-id"), RemoteHost: m.str("remote-host"), RemoteID: m.str("remote-id"),
		Algorithms:  joinAlg(m.str("encr-alg"), m.str("encr-keysize"), m.str("integ-alg"), m.str("prf-alg"), m.str("dh-group")),
		Established: atoi64(m.str("established")), Rekey: atoi64(m.str("rekey-time")), Children: []agentapi.IPsecChildSA{},
		User: ipsecUser(m), VirtualIPs: m.list("remote-vips")}
	if c := m.section("child-sas"); c != nil {
		for _, k := range c.keys {
			ch := c.section(k)
			if ch == nil {
				continue
			}
			sa.Children = append(sa.Children, agentapi.IPsecChildSA{
				ID: ch.str("uniqueid"), State: ch.str("state"), Algorithm: joinAlg(ch.str("encr-alg"), ch.str("encr-keysize"), ch.str("integ-alg")),
				Encap: ch.str("encap") == "yes", LocalTS: nonNil(ch.list("local-ts")), RemoteTS: nonNil(ch.list("remote-ts")),
				BytesIn: atou64(ch.str("bytes-in")), BytesOut: atou64(ch.str("bytes-out")),
				PacketsIn: atou64(ch.str("packets-in")), PacketsOut: atou64(ch.str("packets-out")), Installed: atoi64(ch.str("install-time")),
			})
		}
	}
	return sa
}

// ipsecUser is a remote-access client's user: its EAP identity, or its
// IKE identity (a certificate's: the user's name, or "CN=alice" from a
// client that sends its subject); "" for a site-to-site peer.
func ipsecUser(m *viciMsg) string {
	if u := m.str("remote-eap-id"); u != "" {
		return u
	}
	// charon leaves the EAP identity out when it is the IKE identity.
	if len(m.list("remote-vips")) == 0 {
		return "" // not a remote-access client
	}
	id := m.str("remote-id")
	if u, ok := strings.CutPrefix(id, "CN="); ok {
		return u
	}
	return id
}

// ipsecTunnelOf is the interface a connection is of: its name, or for a
// remote-access tunnel's certificate users render.IPsecCertConnection's.
func ipsecTunnelOf(tunnels []*fwconfig.Interface, conn string) string {
	for _, ifc := range tunnels {
		if conn == ifc.Name || (ifc.IPsec.RemoteAccess() != nil && strings.HasPrefix(conn, ifc.Name+"-cert")) {
			return ifc.Name
		}
	}
	return conn
}

// joinAlg joins the algorithms charon names: AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384.
func joinAlg(encr, keysize string, rest ...string) string {
	var parts []string
	if encr != "" {
		if keysize != "" {
			encr += "-" + keysize
		}
		parts = append(parts, encr)
	}
	for _, r := range rest {
		if r != "" {
			parts = append(parts, r)
		}
	}
	return strings.Join(parts, "/")
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func atou64(s string) uint64 {
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// ipsecTakeover sets up the tunnels that start always at once when this
// host of a firewall cluster becomes active: behind the standby's closed
// gate, charon's tries failed and it waits longer between each. The
// half-open IKE SA of the try in progress is dropped first; the peer
// replaces its SA with the old active host by the new one.
func (a *Agent) ipsecTakeover(ctx context.Context, in *fwconfig.Instance) {
	files := a.cfg.Paths.Files(in)
	for _, ifc := range in.IPsecTunnels() {
		if ifc.IPsec.RemoteAccess() != nil || ifc.IPsec.Peer.Start != fwconfig.IPsecStartAlways {
			continue
		}
		// No SA to end is no error.
		_ = a.doBg(ctx, swanctl(files, "--terminate", "--ike", ifc.Name, "--force", "--timeout", "-1"))
		if err := a.doBg(ctx, swanctl(files, "--initiate", "--child", ifc.Name, "--timeout", "-1")); err != nil {
			slog.Warn("ha: takeover: ipsec", "instance", in.Name, "interface", ifc.Name, "err", err)
		}
	}
}

// doBg runs a command outside an apply.
func (a *Agent) doBg(ctx context.Context, c command) error {
	_, err := a.bg.RunInput(ctx, c.Netns, c.Stdin, c.Name, c.Args...)
	return err
}

// IPsecCA is what a client of a remote-access tunnel needs to trust it:
// the server's identity, and the root of its certificate's chain when that
// is self-signed (a client knows a system CA).
func (a *Agent) IPsecCA(instance, iface string) (*agentapi.IPsecCA, error) {
	a.mu.Lock()
	doc := a.applied
	a.mu.Unlock()
	var in *fwconfig.Instance
	if doc != nil {
		in = doc.Instance(instance)
	}
	if in == nil {
		return nil, fmt.Errorf("no instance %s", instance)
	}
	for _, ifc := range in.IPsecTunnels() {
		x := ifc.IPsec.RemoteAccess()
		if ifc.Name != iface || x == nil {
			continue
		}
		chain, err := os.ReadFile(filepath.Join(a.cfg.Paths.CertificateDir(instance, x.Certificate), acme.FullChainFile))
		if err != nil {
			return nil, fmt.Errorf("no certificate %s yet", x.Certificate)
		}
		out := &agentapi.IPsecCA{Identity: render.IPsecServerID(in, ifc.IPsec, x)}
		out.CA = chainRoot(chain)
		return out, nil
	}
	return nil, fmt.Errorf("%s has no remote-access tunnel %s", instance, iface)
}

// chainRoot is the last certificate of a chain when it is self-signed (a
// private CA, or a self-signed certificate), as PEM; else empty.
func chainRoot(chain []byte) string {
	var top *x509.Certificate
	for rest := chain; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			top = c
		}
	}
	if top == nil || string(top.RawIssuer) != string(top.RawSubject) ||
		top.CheckSignature(top.SignatureAlgorithm, top.RawTBSCertificate, top.Signature) != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: top.Raw}))
}

// ResetIPsec ends a tunnel's SAs: all of them, or with user those of that
// remote-access user (who may connect again). A site-to-site tunnel that
// starts always is set up again at once. It returns how many IKE SAs ended.
func (a *Agent) ResetIPsec(ctx context.Context, instance, iface, user string) (int, error) {
	a.mu.Lock()
	doc := a.applied
	a.mu.Unlock()
	var in *fwconfig.Instance
	if doc != nil {
		in = doc.Instance(instance)
	}
	if in == nil {
		return 0, fmt.Errorf("no instance %s", instance)
	}
	tunnels := in.IPsecTunnels()
	i := slices.IndexFunc(tunnels, func(t *fwconfig.Interface) bool { return t.Name == iface })
	if i < 0 {
		return 0, fmt.Errorf("%s has no IPsec tunnel %s", instance, iface)
	}
	files := a.cfg.Paths.Files(in)
	n, err := a.endIPsec(ctx, files, func(conn, u string) bool {
		return ipsecTunnelOf(tunnels, conn) == iface && (user == "" || u == user)
	})
	if err != nil {
		return n, err
	}
	if t := tunnels[i].IPsec; user == "" && t.RemoteAccess() == nil && t.Peer.Start == fwconfig.IPsecStartAlways && !a.cfg.DryRun {
		if err := a.doBg(ctx, swanctl(files, "--initiate", "--child", iface, "--timeout", "-1")); err != nil {
			return n, err
		}
	}
	return n, nil
}
