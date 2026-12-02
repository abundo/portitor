// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package ldapauth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/oiweiwei/go-msrpc/dcerpc"
	"github.com/oiweiwei/go-msrpc/msrpc/dtyp"
	"github.com/oiweiwei/go-msrpc/msrpc/epm/epm/v3"
	"github.com/oiweiwei/go-msrpc/msrpc/nrpc/logon/v1"
	"github.com/oiweiwei/go-msrpc/ssp"
	"github.com/oiweiwei/go-msrpc/ssp/credential"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"

	_ "github.com/oiweiwei/go-msrpc/msrpc/erref/ntstatus" // NTSTATUS names in errors
)

// MS-CHAPv2 at an Active Directory domain controller (from factum2's
// internal/radius/adlogon.go): the domain controller checks the response
// over NETLOGON's secure channel, which the firewall opens as a computer
// account of the domain, and answers the user's session key, MD4 of the
// password's NT hash, which the MS-CHAPv2 success message and the MPPE keys
// are made of. No password or hash of it is kept anywhere here.

// ErrBadCredentials is a wrong user name or password at the domain
// controller, not an outage.
var ErrBadCredentials = errors.New("bad credentials")

// Machine is the Active Directory computer account that opens the NETLOGON
// channel. Account is the SAM name, with the trailing $; Domain the NetBIOS
// or DNS domain (empty: from the base DN).
type Machine struct {
	Account  string
	Password string
	Domain   string
}

// VerifyMSCHAPv2 asks the directory's domain controller (cfg.Host) whether
// an MS-CHAPv2 response is right: challenge is ChallengeHash's 8 bytes,
// ntResponse the 24-byte NT-Response. It returns MD4 of the NT hash.
//
// go-msrpc's secure channel takes the computer account's credential from
// its process-wide store alone (a context's own is refused at the Netlogon
// step), and that store only grows: call it in a process of its own, once
// (portitor-agent netlogon-verify).
func VerifyMSCHAPv2(ctx context.Context, cfg Config, machine Machine, username string, challenge, ntResponse []byte) ([]byte, error) {
	if !strings.EqualFold(cfg.ServerType, "ad") {
		return nil, errors.New("MS-CHAPv2 needs Active Directory")
	}
	if strings.TrimSpace(machine.Account) == "" || machine.Password == "" {
		return nil, errors.New("MS-CHAPv2 needs the directory server's computer account")
	}
	host := strings.TrimSpace(cfg.Host)
	key, err := netlogonVerify(ctx, host, "", machine, cfg.BaseDN, username, challenge, ntResponse)
	if err == nil || errors.Is(err, ErrBadCredentials) || !strings.Contains(err.Error(), "abstract syntax not supported") {
		return key, err
	}
	// The endpoint the mapper names for Netlogon doesn't serve it (Samba):
	// the mapper's other TCP endpoints.
	ports, perr := tcpEndpoints(ctx, host)
	if perr != nil {
		return nil, err
	}
	for _, port := range ports {
		key, e := netlogonVerify(ctx, host, port, machine, cfg.BaseDN, username, challenge, ntResponse)
		if e == nil || errors.Is(e, ErrBadCredentials) {
			return key, e
		}
	}
	return nil, err
}

// tcpEndpoints are the TCP ports the domain controller's endpoint mapper
// lists, once each.
func tcpEndpoints(ctx context.Context, host string) ([]string, error) {
	cc, err := dcerpc.Dial(ctx, "ncacn_ip_tcp:"+host+"[135]", dcerpc.WithInsecure())
	if err != nil {
		return nil, err
	}
	defer cc.Close(ctx)
	cli, err := epm.NewEpmClient(ctx, cc, dcerpc.WithInsecure())
	if err != nil {
		return nil, err
	}
	resp, err := cli.Lookup(ctx, &epm.LookupRequest{InquiryType: 0, MaxEntries: 500})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range resp.Entries {
		if e.Tower == nil {
			continue
		}
		b := e.Tower.Binding().StringBinding
		if b.ProtocolSequence.String() == "ncacn_ip_tcp" && b.Endpoint != "" && !slices.Contains(out, b.Endpoint) {
			out = append(out, b.Endpoint)
		}
	}
	return out, nil
}

var netlogonOnce sync.Once

func netlogonVerify(ctx context.Context, host, port string, machine Machine, baseDN, username string, challenge, ntResponse []byte) ([]byte, error) {
	account := machine.Account
	if !strings.HasSuffix(account, "$") {
		account += "$"
	}
	workstation := strings.TrimSuffix(account, "$")
	domain := strings.TrimSpace(machine.Domain)
	if domain == "" {
		domain = dnsDomain(baseDN)
	}
	// The process's store (see VerifyMSCHAPv2): the computer account
	// authenticates the first bind (SPNEGO, NTLM), then the secure channel
	// its own (Netlogon).
	netlogonOnce.Do(func() {
		gssapi.AddMechanism(ssp.SPNEGO)
		gssapi.AddMechanism(ssp.NTLM)
		gssapi.AddMechanism(ssp.Netlogon)
		gssapi.AddCredential(credential.NewFromPassword(account, machine.Password,
			credential.Workstation(workstation), credential.Domain(domain)))
	})
	ctx = gssapi.NewSecurityContext(ctx)
	var cc dcerpc.Conn
	var err error
	if port == "" {
		cc, err = dcerpc.Dial(ctx, host, epm.EndpointMapper(ctx, host))
	} else {
		cc, err = dcerpc.Dial(ctx, "ncacn_ip_tcp:"+host+"["+port+"]")
	}
	if err != nil {
		return nil, fmt.Errorf("netlogon dial %s: %w", host, err)
	}
	defer cc.Close(ctx)

	cli, err := logon.NewSecureChannelClient(ctx, cc, dcerpc.WithSeal(), dcerpc.WithEndpoint("ncacn_ip_tcp:"+bracket(port)))
	if err != nil {
		return nil, fmt.Errorf("netlogon channel %s: %w", host, err)
	}
	dc := cli.DomainControllerInfo()
	server := ""
	if dc != nil {
		server = dc.DomainControllerName
	}
	resp, err := cli.SAMLogonEx(ctx, &logon.SAMLogonExRequest{
		LogonServer:  server,
		ComputerName: workstation,
		LogonLevel:   logon.LogonInfoClassNetworkTransitiveInformation,
		LogonInformation: &logon.Level{
			Value: &logon.Level_LogonNetworkTransitive{LogonNetworkTransitive: &logon.NetworkInfo{
				Identity: &logon.LogonIdentityInfo{
					// MS-CHAPv2's NT-Response is NTLMv1's: a domain
					// controller that refuses NTLMv1 lets it through with
					// this flag (MSV1_0_ALLOW_MSVCHAPV2), as for NPS.
					ParameterControl: logon.IdentityAllowNTLMv1,
					LogonDomainName:  &dtyp.UnicodeString{Buffer: domain},
					UserName:         &dtyp.UnicodeString{Buffer: username},
					Workstation:      &dtyp.UnicodeString{Buffer: workstation},
				},
				LMChallenge:         &logon.LMChallenge{Data: challenge},
				NTChallengeResponse: &logon.String{Buffer: ntResponse},
				LMChallengeResponse: &logon.String{Buffer: make([]byte, 24)},
			}},
		},
		ValidationLevel: logon.ValidationInfoClassSAMInfo4,
	})
	if err != nil {
		if badLogon(err) {
			return nil, ErrBadCredentials
		}
		return nil, fmt.Errorf("netlogon %s: %w", host, err)
	}
	if resp == nil || badLogonCode(resp.Return) {
		return nil, ErrBadCredentials
	}
	if resp.Return != 0 {
		return nil, fmt.Errorf("netlogon %s: status %08x", host, uint32(resp.Return))
	}
	info, ok := resp.ValidationInformation.GetValue().(*logon.ValidationSAMInfo4)
	if !ok || info == nil || info.UserSessionKey == nil || len(info.UserSessionKey.Data) < 2 {
		return nil, fmt.Errorf("netlogon %s: no session key", host)
	}
	key := append(append([]byte{}, info.UserSessionKey.Data[0].Data...), info.UserSessionKey.Data[1].Data...)
	if len(key) != 16 || allZero(key) {
		return nil, fmt.Errorf("netlogon %s: empty session key", host)
	}
	return key, nil
}

// bracket is a port as an endpoint: "[49152]", or "" for the mapper's.
func bracket(port string) string {
	if port == "" {
		return ""
	}
	return "[" + port + "]"
}

func dnsDomain(base string) string {
	var parts []string
	for _, p := range strings.Split(base, ",") {
		p = strings.TrimSpace(p)
		if len(p) > 3 && strings.EqualFold(p[:3], "dc=") {
			parts = append(parts, p[3:])
		}
	}
	return strings.Join(parts, ".")
}

func badLogon(err error) bool {
	s := strings.ToLower(err.Error())
	for _, mark := range []string{
		"status_wrong_password",
		"status_logon_failure",
		"status_no_such_user",
		"status_account_restriction",
		"status_account_disabled",
		"status_account_locked_out",
		"status_password_expired",
		"status_password_must_change",
		"status_invalid_logon_hours",
		"c000006a", "c000006d", "c0000064",
	} {
		if strings.Contains(s, mark) {
			return true
		}
	}
	return false
}

func badLogonCode(code int32) bool {
	switch uint32(code) {
	case 0xC000006A, 0xC000006D, 0xC0000064, 0xC000006E,
		0xC0000071, 0xC0000072, 0xC0000234, 0xC000006F, 0xC0000224:
		return true
	default:
		return false
	}
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
