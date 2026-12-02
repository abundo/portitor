// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/abundo/portitor/internal/acme"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/radius"
)

// The password logins of IPsec remote access: charon's eap-radius plugin
// passes each EAP conversation to the agent's RADIUS server, a UDP socket on
// loopback in the instance's namespace (fwconfig.IPsecRADIUSPort), which
// answers EAP-GTC, EAP-TTLS (with the tunnel's certificate) and
// EAP-MSCHAPv2, and checks the password as OpenVPN's logins are checked
// (vpnAuth.login). Only charon, in the same namespace, can reach it; it
// shares the agent's secret (ipsecRADIUSSecret).

// ipsecRADIUSItem is an instance's server as the applied document declares
// it: its namespace, and who may log in.
type ipsecRADIUSItem struct {
	instance, netns, iface string
	login                  fwconfig.VPNLogin
	dir                    []fwconfig.LDAPServer
	mschapv2               bool
	// certDir holds the tunnel's certificate, EAP-TTLS's.
	certDir string
}

type ipsecRADIUS struct {
	auth   *vpnAuth
	secret func() string

	mu        sync.Mutex
	listeners map[string]*radiusListener // by instance
}

type radiusListener struct {
	cancel context.CancelFunc
	conn   net.PacketConn
	netns  string

	mu   sync.Mutex
	item ipsecRADIUSItem
}

func newIPsecRADIUS(auth *vpnAuth, secret func() string) *ipsecRADIUS {
	return &ipsecRADIUS{auth: auth, secret: secret, listeners: map[string]*radiusListener{}}
}

// Reconcile starts a server for each instance that takes password logins,
// gives a running one the new users, and stops the rest.
func (r *ipsecRADIUS) Reconcile(want []ipsecRADIUSItem) {
	r.mu.Lock()
	defer r.mu.Unlock()
	keep := map[string]bool{}
	for _, it := range want {
		keep[it.instance] = true
		if l := r.listeners[it.instance]; l != nil && l.netns == it.netns {
			l.mu.Lock()
			l.item = it
			l.mu.Unlock()
			continue
		} else if l != nil {
			l.stop()
		}
		l, err := r.start(it)
		if err != nil {
			slog.Warn("ipsec: radius server", "instance", it.instance, "err", err)
			delete(r.listeners, it.instance)
			continue
		}
		r.listeners[it.instance] = l
	}
	for name, l := range r.listeners {
		if !keep[name] {
			l.stop()
			delete(r.listeners, name)
		}
	}
}

// Stop stops every server.
func (r *ipsecRADIUS) Stop() { r.Reconcile(nil) }

func (r *ipsecRADIUS) start(it ipsecRADIUSItem) (*radiusListener, error) {
	var conn net.PacketConn
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(fwconfig.IPsecRADIUSPort))
	err := withNetns(it.netns, func() error {
		var err error
		conn, err = net.ListenPacket("udp4", addr)
		return err
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &radiusListener{cancel: cancel, conn: conn, netns: it.netns, item: it}
	item := func() ipsecRADIUSItem {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.item
	}
	srv := radius.NewServer(r.secret(), radius.Methods{
		Check: func(ctx context.Context, user, password string) error { return r.check(ctx, item(), user, password) },
		MSCHAPv2: func(ctx context.Context, user string, challenge, nt []byte) ([]byte, error) {
			return r.checkMSCHAPv2(ctx, item(), user, challenge, nt)
		},
		// Offered first to a user who isn't local, when the tunnel
		// takes it: a local user has no NT hash here.
		UseMSCHAPv2: func(user string) bool {
			it := item()
			u := it.login.User(user)
			return it.mschapv2 && (u == nil || u.LDAP)
		},
		// Read at each login, so a renewed certificate is taken.
		Certificate: func() (*tls.Certificate, error) {
			dir := item().certDir
			c, err := tls.LoadX509KeyPair(filepath.Join(dir, acme.FullChainFile), filepath.Join(dir, acme.PrivKeyFile))
			return &c, err
		},
	})
	go l.serve(ctx, srv)
	return l, nil
}

func (l *radiusListener) stop() {
	l.cancel()
	_ = l.conn.Close()
}

// serve answers each packet in its own goroutine: a refused login waits.
func (l *radiusListener) serve(ctx context.Context, srv *radius.Server) {
	buf := make([]byte, 4096)
	for {
		n, from, err := l.conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				slog.Warn("ipsec: radius read", "err", err)
			}
			return
		}
		// Only charon, on loopback in this namespace.
		if u, ok := from.(*net.UDPAddr); !ok || !u.IP.IsLoopback() {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		go func() {
			if out := srv.Handle(ctx, pkt); out != nil {
				_, _ = l.conn.WriteTo(out, from)
			}
		}()
	}
}

// check is a password login: with two-factor login, of a user who has a
// TOTP secret (or of everyone, when it is required) the last six digits
// are the code. A refused login waits before its answer.
func (r *ipsecRADIUS) check(ctx context.Context, it ipsecRADIUSItem, user, password string) error {
	code := ""
	if l := it.login; l.TwoFactor != fwconfig.VPNTwoFactorOff {
		u := l.User(user)
		if (u != nil && u.TOTP != "") || l.TwoFactor == fwconfig.VPNTwoFactorRequired {
			password, code = splitCode(password)
		}
	}
	log := slog.With("instance", it.instance, "interface", it.iface, "user", user)
	source, err := r.auth.login(ctx, it.login, it.dir, user, password, code)
	if err != nil {
		log.Warn("ipsec: login refused", "err", err)
		sleepCtx(ctx, r.auth.failDelay)
		return err
	}
	log.Info("ipsec: login", "checked_by", source)
	return nil
}

// checkMSCHAPv2 is an MS-CHAPv2 login, at the directory's domain
// controllers, when the tunnel takes it. A refused login waits.
func (r *ipsecRADIUS) checkMSCHAPv2(ctx context.Context, it ipsecRADIUSItem, user string, challenge, nt []byte) ([]byte, error) {
	log := slog.With("instance", it.instance, "interface", it.iface, "user", user, "method", "mschapv2")
	if !it.mschapv2 {
		return nil, errors.New("MS-CHAPv2 is off")
	}
	hh, source, err := r.auth.loginMSCHAPv2(ctx, it.login, it.dir, user, challenge, nt)
	if err != nil {
		log.Warn("ipsec: login refused", "err", err)
		sleepCtx(ctx, r.auth.failDelay)
		return nil, err
	}
	log.Info("ipsec: login", "checked_by", source)
	return hh, nil
}

// splitCode splits the six digits at the end of what was sent from the
// password before them.
func splitCode(s string) (password, code string) {
	if len(s) <= 6 {
		return s, ""
	}
	p, c := s[:len(s)-6], s[len(s)-6:]
	if strings.Trim(c, "0123456789") != "" {
		return s, ""
	}
	return p, c
}

// ipsecRADIUSItems are the instance's servers: the remote-access tunnel
// with password logins, if any.
func ipsecRADIUSItems(in *fwconfig.Instance, ns string, dir *fwconfig.Directory, certDir func(instance, name string) string) []ipsecRADIUSItem {
	for _, ifc := range in.IPsecTunnels() {
		if x := ifc.IPsec.RemoteAccess(); x != nil && x.Password {
			it := ipsecRADIUSItem{instance: in.Name, netns: ns, iface: ifc.Name, login: x.VPNLogin, mschapv2: x.MSCHAPv2,
				certDir: certDir(in.Name, x.Certificate)}
			if dir != nil {
				it.dir = dir.Servers
			}
			return []ipsecRADIUSItem{it}
		}
	}
	return nil
}

// ipsecRADIUSSecret is the secret charon and the agent's RADIUS servers
// share, made once and kept in the state directory (also in a dry run, as
// the agent's own state is).
func (a *Agent) ipsecRADIUSSecret() string {
	a.radiusSecretOnce.Do(func() {
		path := filepath.Join(a.cfg.Paths.StateDir, "ipsec-radius.secret")
		if b, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(b))) >= 32 {
			a.radiusSecret = strings.TrimSpace(string(b))
			return
		}
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			slog.Error("ipsec: radius secret", "err", err)
			return
		}
		s := hex.EncodeToString(b)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
			if err := os.WriteFile(path, []byte(s+"\n"), 0o600); err != nil {
				slog.Error("ipsec: radius secret", "err", err)
			}
		}
		a.radiusSecret = s
	})
	return a.radiusSecret
}
