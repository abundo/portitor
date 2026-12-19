// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/ldapauth"
	"github.com/abundo/portitor/internal/totp"
)

// The VPN logins (OpenVPN's, IPsec's remote access): a user name and
// password, and with two-factor login a TOTP code, checked as
// portitor-config checks a GUI login, against a server's fwconfig.VPNLogin
// and the document's Directory.

// Errors of a login.
var (
	errNoSuchUser  = errors.New("no such user")
	errBadPassword = errors.New("wrong password")
	errNotMember   = errors.New("not a member of the group")
	errBadCode     = errors.New("wrong or used two-factor code")
	errNoTwoFactor = errors.New("two-factor login is not set up")
)

// vpnFailDelay is how long a refused login waits for its answer, to slow
// down guessing.
const vpnFailDelay = 2 * time.Second

// vpnLocal is what checked a local user's password.
const vpnLocal = "local"

// vpnAuth checks VPN logins; one for all of the agent's VPN servers.
type vpnAuth struct {
	// ldapAuth checks a password at a directory server
	// (directoryAuthenticate; a fake in tests).
	ldapAuth func(ctx context.Context, l fwconfig.LDAPServer, user, password string) (bool, *ldapauth.UserInfo, error)
	// mschapAuth checks an MS-CHAPv2 response at a domain controller, and
	// ldapLookup finds a user (directoryMSCHAPv2, directoryLookup; fakes
	// in tests).
	mschapAuth func(ctx context.Context, l fwconfig.LDAPServer, user string, challenge, nt []byte) ([]byte, error)
	ldapLookup func(ctx context.Context, l fwconfig.LDAPServer, user string) (*ldapauth.UserInfo, error)
	failDelay  time.Duration
	// logins are the directory logins of users the firewall doesn't
	// have, for portitor-config to copy (GET /v1/directory/logins).
	logins *ring[agentapi.DirectoryLogin]

	mu sync.Mutex
	// totpStep is each user's last TOTP step let in, so a code is good
	// once (on every VPN server).
	totpStep map[string]int64
	// groups are each directory user's groups at their last VPN login,
	// for the rules that match a role's members (vpnsets.go).
	groups map[string][]string
	// groupsFile keeps groups across restarts ("" in tests: memory only).
	groupsFile string
	// changed is told of a VPN session that started or ended, to bring
	// the rules' user and role sets up to date at once (vpnsets.go).
	changed chan struct{}
}

// sessionsChanged wakes the VPN sets' sync.
func (m *vpnAuth) sessionsChanged() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

// setGroups keeps a directory user's groups at a login.
func (m *vpnAuth) setGroups(user string, groups []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if slices.Equal(m.groups[user], groups) {
		return
	}
	m.groups[user] = slices.Clone(groups)
	if m.groupsFile != "" {
		if err := writeJSON(m.groupsFile, m.groups, 0o600); err != nil {
			slog.Warn("vpn logins: keeping the directory groups", "err", err)
		}
	}
}

// loadGroups reads the directory groups kept in path, and keeps them
// there from now on.
func (m *vpnAuth) loadGroups(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groupsFile = path
	var g map[string][]string
	if err := readJSON(path, &g); err == nil && g != nil {
		m.groups = g
	}
}

// groupsOf returns the directory groups of each user who logged in.
func (m *vpnAuth) groupsOf() map[string][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.groups)
}

func newVPNAuth() *vpnAuth {
	return &vpnAuth{ldapAuth: directoryAuthenticate, mschapAuth: directoryMSCHAPv2, ldapLookup: directoryLookup, failDelay: vpnFailDelay, totpStep: map[string]int64{}, groups: map[string][]string{}, changed: make(chan struct{}, 1),
		logins: newRing(500, func(l *agentapi.DirectoryLogin) *int64 { return &l.ID })}
}

// login follows portitor-config's login path (web authenticateUser): a
// local user's password is checked against its hash; a directory user's,
// and a user the firewall doesn't have, at the directory's servers in
// order, the first to accept it deciding. A user the firewall doesn't
// have is then reported, to be copied to the users. With a required role,
// a user must be a member, or a directory user in one of the role's
// groups. With two-factor login, code is then checked (secondFactor). It
// returns what checked the password.
func (m *vpnAuth) login(ctx context.Context, l fwconfig.VPNLogin, dir []fwconfig.LDAPServer, user, password, code string) (string, error) {
	if !fwconfig.ValidVPNUser(user) {
		return "", errors.New("invalid user name")
	}
	if password == "" || len(password) > 1024 {
		return "", errBadPassword
	}
	i := slices.IndexFunc(l.Users, func(u fwconfig.VPNUser) bool { return u.Name == user })
	if i >= 0 && !l.Users[i].LDAP {
		u := l.Users[i]
		if u.Denied {
			return "", errNotMember
		}
		if bcrypt.CompareHashAndPassword([]byte(u.Hash), []byte(password)) != nil {
			return "", errBadPassword
		}
		return vpnLocal, m.secondFactor(l.TwoFactor, user, u.TOTP, code)
	}
	server, info, err := m.directory(ctx, dir, user, password)
	if err != nil {
		return "", err
	}
	if i < 0 {
		// Copied even when the role refuses, as a GUI login is.
		m.logins.add(agentapi.DirectoryLogin{Time: time.Now().UTC(), User: user, Server: server,
			DN: info.DN, Email: info.Email, DisplayName: info.DisplayName, Groups: info.Groups})
	}
	if l.RequireRole && (i < 0 || l.Users[i].Denied) && !ldapauth.InGroups(info.Groups, l.RoleGroups) {
		return "", fmt.Errorf("%s: %w", server, errNotMember)
	}
	m.setGroups(user, info.Groups)
	secret := ""
	if i >= 0 {
		secret = l.Users[i].TOTP
	}
	if err := m.secondFactor(l.TwoFactor, user, secret, code); err != nil {
		return "", fmt.Errorf("%s: %w", server, err)
	}
	return server, nil
}

// secondFactor checks the TOTP code of a user whose password was right:
// with two-factor login, a user with a secret needs a code of now not used
// before; one without may log in only when it isn't required.
func (m *vpnAuth) secondFactor(mode, user, secret, code string) error {
	switch {
	case mode == fwconfig.VPNTwoFactorOff:
		return nil
	case secret == "" && mode == fwconfig.VPNTwoFactorRequired:
		return errNoTwoFactor
	case secret == "":
		return nil
	}
	step := totp.Match(secret, strings.ReplaceAll(code, " ", ""), time.Now())
	if step == 0 {
		return errBadCode
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if step <= m.totpStep[user] {
		return errBadCode
	}
	m.totpStep[user] = step
	return nil
}

// directory checks a password at each server in turn: one that is down
// or doesn't accept it is passed over. It returns the server that did.
func (m *vpnAuth) directory(ctx context.Context, servers []fwconfig.LDAPServer, user, password string) (string, *ldapauth.UserInfo, error) {
	if len(servers) == 0 {
		return "", nil, errNoSuchUser
	}
	var errs []error
	for _, l := range servers {
		lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		ok, info, err := m.ldapAuth(lctx, l, user, password)
		cancel()
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %w", l.Name, err))
		case ok:
			return l.Name, info, nil
		}
	}
	if len(errs) > 0 {
		return "", nil, fmt.Errorf("no directory server accepted the password: %w", errors.Join(errs...))
	}
	return "", nil, errors.New("no directory server accepted the password")
}

// directoryAuthenticate checks a password at one directory server, from
// the agent's namespace.
func directoryAuthenticate(ctx context.Context, l fwconfig.LDAPServer, user, password string) (bool, *ldapauth.UserInfo, error) {
	return ldapauth.Authenticate(ctx, LDAPConfig(l), user, password)
}

// LDAPConfig is a directory server as ldapauth takes it.
func LDAPConfig(l fwconfig.LDAPServer) ldapauth.Config {
	return ldapauth.Config{
		Host: l.Host, Port: l.Port, TLSMode: l.TLSMode, SkipTLSVerify: l.SkipTLSVerify, CACert: l.CACert, ServerType: l.ServerType,
		BindDN: l.BindDN, BindPassword: l.BindPassword, BaseDN: l.BaseDN, UserFilter: l.UserFilter, AttrGroups: l.AttrGroups,
	}
}

// loginMSCHAPv2 checks an MS-CHAPv2 login: at the directory's Active
// Directory servers with a computer account, in order, the domain
// controller checking the response and answering MD4 of the NT hash, which
// it returns. A local user has no NT hash here and is refused, as is a user
// two-factor login applies to (MS-CHAPv2 carries no code). The required
// role is checked by the user's groups, looked up with the search identity.
func (m *vpnAuth) loginMSCHAPv2(ctx context.Context, l fwconfig.VPNLogin, dir []fwconfig.LDAPServer, user string, challenge, nt []byte) ([]byte, string, error) {
	if !fwconfig.ValidVPNUser(user) {
		return nil, "", errors.New("invalid user name")
	}
	u := l.User(user)
	switch {
	case u != nil && !u.LDAP:
		return nil, "", errors.New("a local user: MS-CHAPv2 is for directory users")
	case l.TwoFactor == fwconfig.VPNTwoFactorRequired || (u != nil && u.TOTP != ""):
		return nil, "", errNoTwoFactor
	}
	var errs []error
	for _, srv := range dir {
		if !srv.MSCHAPv2() {
			continue
		}
		lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		hh, err := m.mschapAuth(lctx, srv, user, challenge, nt)
		cancel()
		if errors.Is(err, ldapauth.ErrBadCredentials) {
			return nil, "", fmt.Errorf("%s: %w", srv.Name, errBadPassword)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", srv.Name, err))
			continue
		}
		lctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		info, err := m.ldapLookup(lctx, srv, user)
		cancel()
		if err != nil || info == nil {
			errs = append(errs, fmt.Errorf("%s: the user's groups: %v", srv.Name, err))
			continue
		}
		if u == nil {
			m.logins.add(agentapi.DirectoryLogin{Time: time.Now().UTC(), User: user, Server: srv.Name,
				DN: info.DN, Email: info.Email, DisplayName: info.DisplayName, Groups: info.Groups})
		}
		if l.RequireRole && (u == nil || u.Denied) && !ldapauth.InGroups(info.Groups, l.RoleGroups) {
			return nil, "", fmt.Errorf("%s: %w", srv.Name, errNotMember)
		}
		m.setGroups(user, info.Groups)
		return hh, srv.Name, nil
	}
	if len(errs) > 0 {
		return nil, "", fmt.Errorf("no domain controller checked the login: %w", errors.Join(errs...))
	}
	return nil, "", errors.New("no Active Directory server with a computer account")
}

// netlogonRequest is what portitor-agent netlogon-verify reads, and
// netlogonResponse what it writes.
type netlogonRequest struct {
	Server    fwconfig.LDAPServer `json:"server"`
	User      string              `json:"user"`
	Challenge []byte              `json:"challenge"`
	Response  []byte              `json:"response"`
}

type netlogonResponse struct {
	Key            []byte `json:"key,omitempty"`
	Error          string `json:"error,omitempty"`
	BadCredentials bool   `json:"bad_credentials,omitempty"`
}

// directoryMSCHAPv2 checks an MS-CHAPv2 response at one directory server's
// domain controller, in a process of its own (portitor-agent
// netlogon-verify, ldapauth.VerifyMSCHAPv2), the request on its stdin, so
// the computer account's password is on no command line.
func directoryMSCHAPv2(ctx context.Context, l fwconfig.LDAPServer, user string, challenge, nt []byte) ([]byte, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	in, err := json.Marshal(netlogonRequest{Server: l, User: user, Challenge: challenge, Response: nt})
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, self, "netlogon-verify")
	cmd.Stdin = bytes.NewReader(in)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("netlogon-verify: %w: %s", err, strings.TrimSpace(errOut.String()))
	}
	var r netlogonResponse
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		return nil, fmt.Errorf("netlogon-verify: %w", err)
	}
	switch {
	case r.BadCredentials:
		return nil, ldapauth.ErrBadCredentials
	case r.Error != "":
		return nil, errors.New(r.Error)
	}
	return r.Key, nil
}

// NetlogonVerifyMain is portitor-agent netlogon-verify: one check, the
// request read from r, the answer written to w.
func NetlogonVerifyMain(ctx context.Context, r io.Reader, w io.Writer) error {
	var req netlogonRequest
	if err := json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(&req); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	l := req.Server
	key, err := ldapauth.VerifyMSCHAPv2(ctx, LDAPConfig(l), ldapauth.Machine{Account: l.MachineAccount, Password: l.MachinePassword, Domain: l.MachineDomain},
		req.User, req.Challenge, req.Response)
	resp := netlogonResponse{Key: key}
	if err != nil {
		resp = netlogonResponse{Error: err.Error(), BadCredentials: errors.Is(err, ldapauth.ErrBadCredentials)}
	}
	return json.NewEncoder(w).Encode(resp)
}

// directoryLookup finds a user at one directory server.
func directoryLookup(ctx context.Context, l fwconfig.LDAPServer, user string) (*ldapauth.UserInfo, error) {
	return ldapauth.Lookup(ctx, LDAPConfig(l), user)
}
