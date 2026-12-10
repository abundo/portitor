// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package agentclient is portitor-config's client for the portitor-agent API.
package agentclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
)

type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// Error is a non-2xx answer from the agent.
type Error struct {
	Status   int
	Message  string
	Problems []string
	// Result is set when an apply failed after changing things (it
	// carries the log and whether the agent rolled back).
	Result *agentapi.ApplyResult
}

func (e *Error) Error() string {
	msg := fmt.Sprintf("agent: %s (HTTP %d)", e.Message, e.Status)
	switch e.Status {
	case http.StatusUnauthorized:
		msg += ": the agent refused the token; set it under Admin → Firewalls (portitor-agent init on the firewall prints it)"
	case http.StatusForbidden:
		msg += ": add this host's address to allow_from in the firewall's /etc/portitor/agent.yaml"
	}
	return msg
}

// ErrFingerprint: the certificate isn't the one pinned.
var ErrFingerprint = errors.New("not the pinned certificate")

// Refused says whether err is the agent's answer, an HTTP error (a wrong
// token, say), or a certificate other than the pinned one, rather than
// not reaching it.
func Refused(err error) bool {
	var e *Error
	return errors.As(err, &e) || errors.Is(err, ErrFingerprint)
}

// New returns a client. With a fingerprint, the agent's certificate is
// pinned (SHA-256 of the leaf certificate, hex, colons allowed) and CA
// validation is skipped; that is how the agent's self-signed certificate
// from `portitor-agent init` is trusted.
func New(baseURL, token, fingerprint string) (*Client, error) {
	if baseURL == "" {
		return nil, errors.New("agent URL is not configured (Settings)")
	}
	if !strings.HasPrefix(baseURL, "https://") {
		return nil, errors.New("agent URL must be https://")
	}
	tlsCfg, err := PinnedTLS("agent", fingerprint)
	if err != nil {
		return nil, err
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		token:   token,
		http: &http.Client{
			Timeout:   5 * time.Minute,
			Transport: &http.Transport{TLSClientConfig: tlsCfg, ResponseHeaderTimeout: 5 * time.Minute},
		},
	}, nil
}

// PinnedTLS is a TLS client config that pins the server's leaf
// certificate by its SHA-256 fingerprint (hex, colons allowed) in place of
// CA validation; without a fingerprint it validates against the system
// CAs. what names the server in errors.
func PinnedTLS(what, fingerprint string) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	fp := strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))
	if fp == "" {
		return tlsCfg, nil
	}
	want, err := hex.DecodeString(fp)
	if err != nil || len(want) != sha256.Size {
		return nil, fmt.Errorf("%s fingerprint must be a SHA-256 hex string", what)
	}
	tlsCfg.InsecureSkipVerify = true // replaced by the pin check below
	tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("%s presented no certificate", what)
		}
		got := sha256.Sum256(rawCerts[0])
		if subtle.ConstantTimeCompare(got[:], want) != 1 {
			return fmt.Errorf("%w: %s certificate fingerprint mismatch (got %s): check the fingerprint under Admin → Firewalls", ErrFingerprint, what, hex.EncodeToString(got[:]))
		}
		return nil
	}
	return tlsCfg, nil
}

// NewLocal talks to the agent's local socket (agent.SocketName), on the
// firewall itself: read-only, no token.
func NewLocal(socket string) *Client {
	return &Client{
		baseURL: "http://agent",
		http: &http.Client{
			Timeout: time.Minute,
			Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			}},
		},
	}
}

// Do sends a request to the API at path (portitor-config's manager API
// uses the same pinning and token).
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	return c.do(ctx, method, path, body, out)
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, ErrFingerprint) {
			return fmt.Errorf("agent: %w", err)
		}
		return fmt.Errorf("agent unreachable: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			agentapi.ErrorResponse
			Result *agentapi.ApplyResult `json:"result"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(data))
		}
		return &Error{Status: resp.StatusCode, Message: e.Error, Problems: e.Problems, Result: e.Result}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (c *Client) Status(ctx context.Context) (*agentapi.Status, error) {
	var st agentapi.Status
	return &st, c.do(ctx, http.MethodGet, "/v1/status", nil, &st)
}

func (c *Client) Neighbours(ctx context.Context) (*agentapi.NeighboursResponse, error) {
	var n agentapi.NeighboursResponse
	return &n, c.do(ctx, http.MethodGet, "/v1/neighbours", nil, &n)
}

// BGP returns the BGP state of the instances that run it.
func (c *Client) BGP(ctx context.Context) (*agentapi.BGPResponse, error) {
	var b agentapi.BGPResponse
	return &b, c.do(ctx, http.MethodGet, "/v1/bgp", nil, &b)
}

// BGPNeighborRoutes returns the prefixes received, filtered and advertised
// of one instance's BGP neighbour.
// vrf is the neighbour's VRF, "" for the main table.
func (c *Client) BGPNeighborRoutes(ctx context.Context, instance, vrf, neighbor string) (*agentapi.BGPNeighborRoutes, error) {
	var b agentapi.BGPNeighborRoutes
	q := url.Values{"instance": {instance}, "vrf": {vrf}, "neighbor": {neighbor}}
	return &b, c.do(ctx, http.MethodGet, "/v1/bgp/routes?"+q.Encode(), nil, &b)
}

// BGPNeighborDetail returns FRR's view of one instance's BGP neighbour.
func (c *Client) BGPNeighborDetail(ctx context.Context, instance, vrf, neighbor string) (*agentapi.BGPNeighborDetail, error) {
	var b agentapi.BGPNeighborDetail
	q := url.Values{"instance": {instance}, "vrf": {vrf}, "neighbor": {neighbor}}
	return &b, c.do(ctx, http.MethodGet, "/v1/bgp/neighbor?"+q.Encode(), nil, &b)
}

// VRRP returns the state of the instances' virtual routers.
func (c *Client) VRRP(ctx context.Context) (*agentapi.VRRPResponse, error) {
	var v agentapi.VRRPResponse
	return &v, c.do(ctx, http.MethodGet, "/v1/vrrp", nil, &v)
}

// Syslog returns rsyslog's state, its syslog servers and the journal's.
func (c *Client) Syslog(ctx context.Context) (*agentapi.SyslogStatus, error) {
	var out agentapi.SyslogStatus
	return &out, c.do(ctx, http.MethodGet, "/v1/syslog", nil, &out)
}

// Integrity returns the agent's checks of the files it wrote.
func (c *Client) Integrity(ctx context.Context) (*agentapi.IntegrityResponse, error) {
	var out agentapi.IntegrityResponse
	return &out, c.do(ctx, http.MethodGet, "/v1/integrity", nil, &out)
}

// ReapplyIntegrity has the agent apply its running document again, which
// writes its files back.
func (c *Client) ReapplyIntegrity(ctx context.Context) (*agentapi.IntegrityResponse, error) {
	var out agentapi.IntegrityResponse
	return &out, c.do(ctx, http.MethodPost, "/v1/integrity/reapply", struct{}{}, &out)
}

// AcknowledgeIntegrity accepts an integrity finding as intended.
func (c *Client) AcknowledgeIntegrity(ctx context.Context, req agentapi.IntegrityAcknowledge) (*agentapi.IntegrityResponse, error) {
	var out agentapi.IntegrityResponse
	return &out, c.do(ctx, http.MethodPost, "/v1/integrity/acknowledge", req, &out)
}

// IntegrityUpdate tells the agent an update begins (step update-begin)
// or ended (update-end).
func (c *Client) IntegrityUpdate(ctx context.Context, step string) error {
	return c.do(ctx, http.MethodPost, "/v1/integrity/"+step, struct{}{}, nil)
}

// NTP returns the instances' NTP sources and statistics.
func (c *Client) NTP(ctx context.Context) (*agentapi.NTPResponse, error) {
	var n agentapi.NTPResponse
	return &n, c.do(ctx, http.MethodGet, "/v1/ntp", nil, &n)
}

// NAT64 returns the instances' NAT64 sessions and counters.
func (c *Client) NAT64(ctx context.Context) (*agentapi.NAT64Response, error) {
	var n agentapi.NAT64Response
	return &n, c.do(ctx, http.MethodGet, "/v1/nat64", nil, &n)
}

// OpenVPN returns the OpenVPN servers and their clients.
// IPsec is the state of the instances' IPsec tunnels.
func (c *Client) IPsec(ctx context.Context) (*agentapi.IPsecResponse, error) {
	var o agentapi.IPsecResponse
	return &o, c.do(ctx, http.MethodGet, "/v1/ipsec", nil, &o)
}

func (c *Client) OpenVPN(ctx context.Context) (*agentapi.OpenVPNResponse, error) {
	var o agentapi.OpenVPNResponse
	return &o, c.do(ctx, http.MethodGet, "/v1/openvpn", nil, &o)
}

// DirectoryLogins returns the directory logins to OpenVPN of users
// portitor-config doesn't have, since after.
func (c *Client) DirectoryLogins(ctx context.Context, after int64) (*agentapi.DirectoryLoginsResponse, error) {
	var o agentapi.DirectoryLoginsResponse
	return &o, c.do(ctx, http.MethodGet, "/v1/directory/logins?after="+strconv.FormatInt(after, 10), nil, &o)
}

// ResetIPsec ends an IPsec tunnel's SAs, or a user's.
func (c *Client) ResetIPsec(ctx context.Context, req agentapi.IPsecResetRequest) (*agentapi.IPsecResetResponse, error) {
	var o agentapi.IPsecResetResponse
	return &o, c.do(ctx, http.MethodPost, "/v1/ipsec/reset", req, &o)
}

// IPsecCA returns what a client of an instance's remote-access tunnel
// needs: the server's identity and its private CA.
func (c *Client) IPsecCA(ctx context.Context, instance, iface string) (*agentapi.IPsecCA, error) {
	var o agentapi.IPsecCA
	return &o, c.do(ctx, http.MethodGet, "/v1/ipsec/"+url.PathEscape(instance)+"/"+url.PathEscape(iface)+"/ca", nil, &o)
}

// OpenVPNCA returns what a client of the instance's OpenVPN server on
// iface trusts.
func (c *Client) OpenVPNCA(ctx context.Context, instance, iface string) (*agentapi.OpenVPNCA, error) {
	var o agentapi.OpenVPNCA
	return &o, c.do(ctx, http.MethodGet, "/v1/openvpn/"+url.PathEscape(instance)+"/"+url.PathEscape(iface)+"/ca", nil, &o)
}

// BFD returns the instances' BFD sessions.
func (c *Client) BFD(ctx context.Context) (*agentapi.BFDResponse, error) {
	var b agentapi.BFDResponse
	return &b, c.do(ctx, http.MethodGet, "/v1/bfd", nil, &b)
}

// OSPF returns the OSPF state of the instances that run it.
func (c *Client) OSPF(ctx context.Context) (*agentapi.OSPFResponse, error) {
	var o agentapi.OSPFResponse
	return &o, c.do(ctx, http.MethodGet, "/v1/ospf", nil, &o)
}

// ISIS returns the IS-IS state of the instances that run it.
func (c *Client) ISIS(ctx context.Context) (*agentapi.ISISResponse, error) {
	var o agentapi.ISISResponse
	return &o, c.do(ctx, http.MethodGet, "/v1/isis", nil, &o)
}

// RoutingTable returns the instances' IPv4 and IPv6 routes.
func (c *Client) RoutingTable(ctx context.Context) (*agentapi.RoutingTableResponse, error) {
	var t agentapi.RoutingTableResponse
	return &t, c.do(ctx, http.MethodGet, "/v1/routing-table", nil, &t)
}

func (c *Client) Leases(ctx context.Context) (*agentapi.LeasesResponse, error) {
	var l agentapi.LeasesResponse
	return &l, c.do(ctx, http.MethodGet, "/v1/leases", nil, &l)
}

// RuleCounters returns the traffic counted per rule since the last apply.
func (c *Client) RuleCounters(ctx context.Context) (*agentapi.RuleCountersResponse, error) {
	var r agentapi.RuleCountersResponse
	return &r, c.do(ctx, http.MethodGet, "/v1/rule-counters", nil, &r)
}

// RateLimits returns the traffic counted per rate limit since the last
// apply.
func (c *Client) RateLimits(ctx context.Context) (*agentapi.RateLimitsResponse, error) {
	var r agentapi.RateLimitsResponse
	return &r, c.do(ctx, http.MethodGet, "/v1/rate-limits", nil, &r)
}

// Logs returns the agent's log records with an id above after.
func (c *Client) Logs(ctx context.Context, after int64) (*agentapi.LogsResponse, error) {
	var l agentapi.LogsResponse
	return &l, c.do(ctx, http.MethodGet, "/v1/logs?after="+strconv.FormatInt(after, 10), nil, &l)
}

// DNSQueryLog returns the logged DNS queries with an id above after.
func (c *Client) DNSQueryLog(ctx context.Context, after int64) (*agentapi.DNSQueryLogResponse, error) {
	var l agentapi.DNSQueryLogResponse
	return &l, c.do(ctx, http.MethodGet, "/v1/dns-query-log?after="+strconv.FormatInt(after, 10), nil, &l)
}

// IDSAlerts returns the IDS alerts with an id above after.
func (c *Client) IDSAlerts(ctx context.Context, after int64) (*agentapi.IDSAlertsResponse, error) {
	var l agentapi.IDSAlertsResponse
	return &l, c.do(ctx, http.MethodGet, "/v1/ids/alerts?after="+strconv.FormatInt(after, 10), nil, &l)
}

// RefreshIDSRuleset starts downloading the IDS ruleset now.
func (c *Client) RefreshIDSRuleset(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/ids/ruleset/refresh", struct{}{}, nil)
}

// PacketLog returns the packets the rulesets logged with an id above after.
func (c *Client) PacketLog(ctx context.Context, after int64) (*agentapi.PacketLogResponse, error) {
	var l agentapi.PacketLogResponse
	return &l, c.do(ctx, http.MethodGet, "/v1/packet-log?after="+strconv.FormatInt(after, 10), nil, &l)
}

func (c *Client) Render(ctx context.Context, doc fwconfig.Document) (*agentapi.RenderResult, error) {
	var r agentapi.RenderResult
	return &r, c.do(ctx, http.MethodPost, "/v1/render", agentapi.RenderRequest{Document: doc}, &r)
}

// ParseNftables has the agent read an nftables file for an import.
func (c *Client) ParseNftables(ctx context.Context, text string) (*agentapi.ParseNftablesResult, error) {
	var r agentapi.ParseNftablesResult
	return &r, c.do(ctx, http.MethodPost, "/v1/nftables/parse", agentapi.ParseNftablesRequest{Text: text}, &r)
}

func (c *Client) Apply(ctx context.Context, doc fwconfig.Document, confirmTimeout int) (*agentapi.ApplyResult, error) {
	var r agentapi.ApplyResult
	return &r, c.do(ctx, http.MethodPost, "/v1/apply", agentapi.ApplyRequest{Document: doc, ConfirmTimeoutSeconds: confirmTimeout}, &r)
}

func (c *Client) Confirm(ctx context.Context, generation int64) error {
	return c.do(ctx, http.MethodPost, "/v1/confirm", agentapi.ConfirmRequest{Generation: generation}, nil)
}

func (c *Client) Rollback(ctx context.Context) (*agentapi.ApplyResult, error) {
	var r agentapi.ApplyResult
	return &r, c.do(ctx, http.MethodPost, "/v1/rollback", struct{}{}, &r)
}

// RunTask starts a task of the applied configuration now.
func (c *Client) RunTask(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodPost, "/v1/tasks/run", agentapi.RunRequest{Name: name}, nil)
}

// RefreshDNSBlocklist starts downloading a DNS blocklist of an instance
// of the applied configuration.
func (c *Client) RefreshDNSBlocklist(ctx context.Context, instance, name string) error {
	return c.do(ctx, http.MethodPost, "/v1/dns/blocklists/refresh", agentapi.DNSBlocklistRequest{Instance: instance, Name: name}, nil)
}

// RenewCertificate orders an ACME certificate of an instance of the
// applied configuration now.
func (c *Client) RenewCertificate(ctx context.Context, instance, name string) error {
	return c.do(ctx, http.MethodPost, "/v1/certificates/renew", agentapi.CertificateRequest{Instance: instance, Name: name}, nil)
}

// RefreshIPList starts downloading an IP list of the applied
// configuration now.
func (c *Client) RefreshIPList(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodPost, "/v1/iplists/refresh", agentapi.RunRequest{Name: name}, nil)
}

// System returns the operating system, its updates and the update jobs.
func (c *Client) System(ctx context.Context) (*agentapi.SystemStatus, error) {
	var st agentapi.SystemStatus
	return &st, c.do(ctx, http.MethodGet, "/v1/system", nil, &st)
}

// StartSystemJob starts an update job (agentapi.JobCheck, ...).
func (c *Client) StartSystemJob(ctx context.Context, req agentapi.SystemJobRequest) error {
	return c.do(ctx, http.MethodPost, "/v1/system/jobs", req, nil)
}

// NICNames are the NIC names the host gives at boot.
func (c *Client) NICNames(ctx context.Context) (*agentapi.NICNamesResponse, error) {
	var out agentapi.NICNamesResponse
	return &out, c.do(ctx, http.MethodGet, "/v1/nics/names", nil, &out)
}

// RenameNIC gives the NIC with the MAC address its name at the next boot
// ("" takes it away).
func (c *Client) RenameNIC(ctx context.Context, req agentapi.NICRenameRequest) (*agentapi.NICNamesResponse, error) {
	var out agentapi.NICNamesResponse
	return &out, c.do(ctx, http.MethodPost, "/v1/nics/rename", req, &out)
}

// Certificate fetches a stored ACME certificate and its private key.
func (c *Client) Certificate(ctx context.Context, instance, name string) (*agentapi.CertificateFiles, error) {
	var out agentapi.CertificateFiles
	err := c.do(ctx, http.MethodGet, "/v1/certificates/"+url.PathEscape(instance)+"/"+url.PathEscape(name), nil, &out)
	return &out, err
}

// Reboot restarts the firewall.
func (c *Client) Reboot(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/system/reboot", struct{}{}, nil)
}

// Console opens the agent's console WebSocket (agentapi.ConsoleResize), in
// the namespace of the named instance (empty: the agent's own).
func (c *Client) Console(ctx context.Context, instance string) (*websocket.Conn, error) {
	u := c.baseURL + "/v1/console"
	if instance != "" {
		u += "?instance=" + url.QueryEscape(instance)
	}
	conn, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{
		HTTPClient: c.http,
		HTTPHeader: http.Header{"Authorization": {"Bearer " + c.token}},
	})
	if err != nil {
		if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
			var e agentapi.ErrorResponse
			if resp.Body != nil {
				data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
				_ = json.Unmarshal(data, &e)
			}
			if e.Error == "" {
				e.Error = http.StatusText(resp.StatusCode)
			}
			return nil, &Error{Status: resp.StatusCode, Message: e.Error}
		}
		return nil, fmt.Errorf("agent unreachable: %w", err)
	}
	return conn, nil
}

// Capture starts a packet capture and returns its pcap stream; closing it
// (or cancelling ctx) stops the capture on the agent.
func (c *Client) Capture(ctx context.Context, req agentapi.CaptureRequest) (io.ReadCloser, error) {
	return c.stream(ctx, "/v1/capture", req)
}

// Trace starts a traceroute and returns its stream of agentapi.TraceEvents
// (JSON lines); closing it (or cancelling ctx) stops mtr on the agent.
func (c *Client) Trace(ctx context.Context, req agentapi.TraceRequest) (io.ReadCloser, error) {
	return c.stream(ctx, "/v1/trace", req)
}

// Probe starts a connectivity test and returns its stream of
// agentapi.ProbeEvents (JSON lines); closing it (or cancelling ctx) stops
// it on the agent.
func (c *Client) Probe(ctx context.Context, req agentapi.ProbeRequest) (io.ReadCloser, error) {
	return c.stream(ctx, "/v1/probe", req)
}

// Iperf starts an iperf3 client or server and returns its stream of
// agentapi.IperfEvents (JSON lines); closing it (or cancelling ctx) stops
// iperf3 on the agent.
func (c *Client) Iperf(ctx context.Context, req agentapi.IperfRequest) (io.ReadCloser, error) {
	return c.stream(ctx, "/v1/iperf", req)
}

// ServiceLog follows a service's journal as text; closing it (or
// cancelling ctx) stops journalctl on the agent.
func (c *Client) ServiceLog(ctx context.Context, req agentapi.ServiceLogRequest) (io.ReadCloser, error) {
	return c.stream(ctx, "/v1/servicelog", req)
}

// Journal follows the host's whole journal as text; closing it (or
// cancelling ctx) stops journalctl on the agent.
func (c *Client) Journal(ctx context.Context, req agentapi.JournalRequest) (io.ReadCloser, error) {
	return c.stream(ctx, "/v1/journal", req)
}

// Connections streams an instance's conntrack table as
// agentapi.ConnectionsSnapshots (JSON lines); closing it (or cancelling
// ctx) ends the stream on the agent.
func (c *Client) Connections(ctx context.Context, req agentapi.ConnectionsRequest) (io.ReadCloser, error) {
	return c.stream(ctx, "/v1/connections", req)
}

// stream posts req and returns the answer's body as it comes.
// RenewDHCP asks the DHCP client of an instance's interface to renew now.
// HA returns the host's HA quorum.
func (c *Client) HA(ctx context.Context) (*agentapi.HAStatus, error) {
	var out agentapi.HAStatus
	return &out, c.do(ctx, http.MethodGet, "/v1/ha", nil, &out)
}

// HAVote grants the host the witness's vote for seconds.
func (c *Client) HAVote(ctx context.Context, seconds int) (*agentapi.HAStatus, error) {
	var out agentapi.HAStatus
	return &out, c.do(ctx, http.MethodPost, "/v1/ha/vote", agentapi.HAVoteRequest{Seconds: seconds}, &out)
}

// HAHeartbeat is the HA peer's beat; the client's token is the pair's
// secret.
func (c *Client) HAHeartbeat(ctx context.Context, req agentapi.HAHeartbeatRequest) (*agentapi.HAHeartbeat, error) {
	var out agentapi.HAHeartbeat
	return &out, c.do(ctx, http.MethodPost, "/v1/ha/heartbeat", req, &out)
}

// HAHandover tells the HA peer that this host has closed and it opens now;
// the client's token is the pair's secret.
func (c *Client) HAHandover(ctx context.Context, req agentapi.HAHeartbeatRequest) error {
	return c.do(ctx, http.MethodPost, "/v1/ha/handover", req, nil)
}

// HADHCP sends an instance's DHCP leases to the HA standby; the client's
// token is the pair's secret.
func (c *Client) HADHCP(ctx context.Context, req agentapi.HADHCPRequest) (*agentapi.HADHCPReply, error) {
	var out agentapi.HADHCPReply
	return &out, c.do(ctx, http.MethodPost, "/v1/ha/dhcp", req, &out)
}

// HASwitchover makes the active host hand over to its standby.
func (c *Client) HASwitchover(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/v1/ha/switchover", nil, nil)
}

// HAPeerConfig is where the host's portitor-config copies the pair's
// configuration from.
func (c *Client) HAPeerConfig(ctx context.Context) (*agentapi.HAPeerConfig, error) {
	var out agentapi.HAPeerConfig
	return &out, c.do(ctx, http.MethodGet, "/v1/ha/peer-config", nil, &out)
}

// HACertificates are the HA peer's ACME certificates, keys included; the
// client's token is the pair's secret.
func (c *Client) HACertificates(ctx context.Context) ([]agentapi.HACertificate, error) {
	var out []agentapi.HACertificate
	return out, c.do(ctx, http.MethodGet, "/v1/ha/certificates", nil, &out)
}

func (c *Client) RenewDHCP(ctx context.Context, req agentapi.DHCPRenewRequest) error {
	return c.do(ctx, http.MethodPost, "/v1/dhcp/renew", req, nil)
}

// FlushConnections empties an instance's conntrack table.
func (c *Client) FlushConnections(ctx context.Context, instance string) error {
	return c.do(ctx, http.MethodPost, "/v1/connections/flush", agentapi.ConnectionsFlushRequest{Instance: instance}, nil)
}

func (c *Client) stream(ctx context.Context, path string, req any) (io.ReadCloser, error) {
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Authorization", "Bearer "+c.token)
	hreq.Header.Set("Content-Type", "application/json")
	// A stream outlives the client's timeout for requests.
	hc := *c.http
	hc.Timeout = 0
	resp, err := hc.Do(hreq)
	if err != nil {
		return nil, fmt.Errorf("agent unreachable: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		var e agentapi.ErrorResponse
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = json.Unmarshal(body, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(body))
		}
		return nil, &Error{Status: resp.StatusCode, Message: e.Error}
	}
	return resp.Body, nil
}

// Events returns the firewall's events selected by q (GET /v1/events's
// query: after, before, kind, instance, severity, since, until, q, limit).
func (c *Client) Events(ctx context.Context, q url.Values) (*agentapi.EventsResponse, error) {
	var out agentapi.EventsResponse
	return &out, c.do(ctx, http.MethodGet, "/v1/events?"+q.Encode(), nil, &out)
}

// Alarms returns the firewall's open alarms.
func (c *Client) Alarms(ctx context.Context) (*agentapi.AlarmsResponse, error) {
	var out agentapi.AlarmsResponse
	return &out, c.do(ctx, http.MethodGet, "/v1/alarms", nil, &out)
}

// PostEvent records portitor-config's own event in the firewall's journal.
func (c *Client) PostEvent(ctx context.Context, e agentapi.EventPost) error {
	return c.do(ctx, http.MethodPost, "/v1/events", e, nil)
}

// AlarmAction acknowledges (op ack) or clears (op clear) an alarm.
func (c *Client) AlarmAction(ctx context.Context, op string, r agentapi.AlarmAction) (*agentapi.AlarmsResponse, error) {
	var out agentapi.AlarmsResponse
	return &out, c.do(ctx, http.MethodPost, "/v1/alarms/"+op, r, &out)
}
