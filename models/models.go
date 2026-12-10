// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package models is the rows of portitor-config: the configuration's, which
// are the tree's entries as rows (package confview, the YANG modules' px:
// mapping; there are no tables behind them), and the deployments
// (records' deployments.jsonl). The gorm tags name the columns, as when they
// were tables (confview/fields.go reads them).
package models

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/ldapauth"
)

type Base struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (b *Base) GetID() uint   { return b.ID }
func (b *Base) SetID(id uint) { b.ID = id }

// StringList is stored as a JSON array in a TEXT column.
type StringList []string

func (s StringList) Value() (driver.Value, error) {
	if s == nil {
		return "[]", nil
	}
	b, err := json.Marshal([]string(s))
	return string(b), err
}

func (s *StringList) Scan(src any) error {
	var data []byte
	switch v := src.(type) {
	case nil:
		*s = StringList{}
		return nil
	case string:
		data = []byte(v)
	case []byte:
		data = v
	default:
		return errors.New("StringList: unsupported type")
	}
	var out []string
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	*s = out
	return nil
}

func (s StringList) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("[]"), nil
	}
	return json.Marshal([]string(s))
}

func (StringList) GormDataType() string { return "text" }

// StringMap is stored as a JSON object in a TEXT column.
type StringMap map[string]string

func (m StringMap) Value() (driver.Value, error) {
	if m == nil {
		return "{}", nil
	}
	b, err := json.Marshal(map[string]string(m))
	return string(b), err
}

func (m *StringMap) Scan(src any) error {
	var data []byte
	switch v := src.(type) {
	case nil:
		*m = StringMap{}
		return nil
	case string:
		data = []byte(v)
	case []byte:
		data = v
	default:
		return errors.New("StringMap: unsupported type")
	}
	out := map[string]string{}
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	*m = out
	return nil
}

func (StringMap) GormDataType() string { return "text" }

// ServicePort is one protocol entry of a service of type
// ServiceTypePorts: a destination port range and optionally a source port
// range. Lo 0 leaves a range out (any port); Hi 0 is Lo.
type ServicePort struct {
	Protocol string `json:"protocol"` // tcp, udp or sctp
	DstLo    int    `json:"dst_lo"`
	DstHi    int    `json:"dst_hi"`
	SrcLo    int    `json:"src_lo"`
	SrcHi    int    `json:"src_hi"`
}

// ServicePortList is stored as a JSON array in a TEXT column.
type ServicePortList []ServicePort

func (s ServicePortList) Value() (driver.Value, error) {
	if s == nil {
		return "[]", nil
	}
	b, err := json.Marshal([]ServicePort(s))
	return string(b), err
}

func (s *ServicePortList) Scan(src any) error {
	var data []byte
	switch v := src.(type) {
	case nil:
		*s = ServicePortList{}
		return nil
	case string:
		data = []byte(v)
	case []byte:
		data = v
	default:
		return errors.New("ServicePortList: unsupported type")
	}
	var out []ServicePort
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	*s = out
	return nil
}

func (s ServicePortList) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("[]"), nil
	}
	return json.Marshal([]ServicePort(s))
}

func (ServicePortList) GormDataType() string { return "text" }

// DnsNameserver is one apex NS of a DnsTemplate, with an optional IPv4 or
// IPv6 Address; a nameserver with both is listed twice. When Name is in a
// zone of the instance, the builder adds the address to that zone as an A
// or AAAA record.
type DnsNameserver struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// UnmarshalJSON also takes a bare name, as nameservers were before they
// had addresses.
func (n *DnsNameserver) UnmarshalJSON(b []byte) error {
	var name string
	if json.Unmarshal(b, &name) == nil {
		*n = DnsNameserver{Name: name}
		return nil
	}
	type plain DnsNameserver
	return json.Unmarshal(b, (*plain)(n))
}

// DnsNameserverList is stored as a JSON array in a TEXT column.
type DnsNameserverList []DnsNameserver

func (l DnsNameserverList) Value() (driver.Value, error) {
	if l == nil {
		return "[]", nil
	}
	b, err := json.Marshal([]DnsNameserver(l))
	return string(b), err
}

func (l *DnsNameserverList) Scan(src any) error {
	var data []byte
	switch v := src.(type) {
	case nil:
		*l = DnsNameserverList{}
		return nil
	case string:
		data = []byte(v)
	case []byte:
		data = v
	default:
		return errors.New("DnsNameserverList: unsupported type")
	}
	var out []DnsNameserver
	if err := json.Unmarshal(data, &out); err != nil {
		return err
	}
	*l = out
	return nil
}

func (l DnsNameserverList) MarshalJSON() ([]byte, error) {
	if l == nil {
		return []byte("[]"), nil
	}
	return json.Marshal([]DnsNameserver(l))
}

// Names returns the nameservers' names, each once.
func (l DnsNameserverList) Names() []string {
	out := []string{}
	for _, n := range l {
		if !slices.Contains(out, n.Name) {
			out = append(out, n.Name)
		}
	}
	return out
}

func (DnsNameserverList) GormDataType() string { return "text" }

type User struct {
	Base
	Username string `gorm:"uniqueIndex" json:"username"`
	FullName string `json:"full_name"`
	Email    string `json:"email"`
	// DateFormat is how the GUI shows dates and times, one of DateFormats.
	DateFormat   string `gorm:"default:locale" json:"date_format"`
	PasswordHash string `json:"-"`
	// LdapServer is the directory server the user was copied from on
	// their first login, whose password is the server's (PasswordHash
	// LDAPPassword); empty for a local user.
	LdapServer string `json:"ldap_server"`
	// Role is RoleAdmin or RoleViewer.
	Role string `json:"role"`
	// TokenVersion invalidates issued sessions when bumped (password
	// change, role change, logout everywhere).
	TokenVersion int `json:"-"`
	// TOTPSecret is the base32 TOTP secret of a user with two-factor
	// login on, else empty. TOTPPending is one being set up, on once a
	// code from it is checked.
	TOTPSecret  string `gorm:"column:totp_secret" json:"-"`
	TOTPPending string `gorm:"column:totp_pending" json:"-"`
	// TOTPLastStep is the time step of the last code accepted, so a code
	// is good once.
	TOTPLastStep int64 `gorm:"column:totp_last_step" json:"-"`
	// RecoveryCodes are the unused recovery codes' SHA-256 hashes (hex, a
	// JSON list).
	RecoveryCodes string `json:"-"`
	// TOTPRequired: the user must set up two-factor login before they
	// may do anything else; an admin sets it.
	TOTPRequired bool `gorm:"column:totp_required" json:"totp_required"`
	// TOTPEnabled tells the GUI whether TOTPSecret is set.
	TOTPEnabled bool `gorm:"-" json:"totp_enabled"`
}

// DateFormats are the values of User.DateFormat: the browser's language,
// YYYY-MM-DD, MM-DD-YYYY and DD-MM-YYYY (with a 24-hour time).
var DateFormats = []string{"locale", "iso", "mdy", "dmy"}

const (
	// RoleAdmin may do everything.
	RoleAdmin = "admin"
	// RoleViewer reads the configuration and status but changes nothing
	// except their own profile and password.
	RoleViewer = "viewer"
	// RoleNone has no access of its own: only what the user's roles grant
	// on instances.
	RoleNone = "none"
)

// Role groups users. A role with an Instance (a name) belongs to that
// instance: it is created and renamed with the instance, and removed at the
// commit that leaves the instance out, never by hand.
type Role struct {
	Base
	Name        string  `gorm:"uniqueIndex" json:"name"`
	Description string  `json:"description"`
	Instance    *string `json:"instance"`
	// Members and Instances (the instances a role made by hand grants)
	// are filled by the roles API, not stored with the row.
	Members   []RoleMember `gorm:"-" json:"members"`
	Instances []string     `gorm:"-" json:"instances"`
}

// RoleInstance grants a role made by hand an instance, by name.
type RoleInstance struct {
	Base
	RoleID   uint   `json:"role_id"`
	Instance string `json:"instance"`
}

// RoleMember puts a user in a role, as RoleAdmin or RoleViewer.
type RoleMember struct {
	Base
	RoleID uint   `json:"role_id"`
	UserID uint   `json:"user_id"`
	Level  string `json:"level"`
}

// ClusterLink is the cluster-role of a firewall cluster's own link between
// its two firewalls (fwconfig.HARoleLink in the document).
const ClusterLink = "cluster_link"

// Firewall is a host portitor-config deploys to, through its agent. The
// first one (ID 1) is the one the installation started with.
type Firewall struct {
	Base
	Name        string `gorm:"uniqueIndex" json:"name"`
	Description string `json:"description"`
	// AgentURL is the portitor-agent API, e.g. https://192.168.1.1:8443, as
	// the network reaches it (its HA peer, a witness); the host's own
	// portitor-config uses its agent_url (Server.agentURL).
	AgentURL string `json:"agent_url"`
	// AgentToken authenticates to the agent. Never sent to the browser;
	// NewAgentToken sets it.
	AgentToken    string `json:"-"`
	NewAgentToken string `gorm:"-" json:"agent_token,omitempty"`
	HasAgentToken bool   `gorm:"-" json:"has_agent_token"`
	// AgentFingerprint pins the agent's self-signed certificate
	// (SHA-256 of the DER, hex). Empty means verify against system CAs.
	AgentFingerprint string `json:"agent_fingerprint"`
	// Generation is the agent's monotonic deploy id: the last one
	// portitor-config handed out to it.
	Generation int64 `json:"generation"`
	// HAPrimaryID makes it the HA secondary of that firewall: it runs the
	// primary's instances, with their peer_* values, and has none of its own.
	HAPrimaryID *uint `gorm:"column:ha_primary_id" json:"ha_primary_id"`
	// HASecret is the pair's heartbeat secret, on the secondary, and
	// HAEpoch the pair's number of promotions (fwconfig.HA.Epoch).
	HASecret string `gorm:"column:ha_secret" json:"-"`
	HAEpoch  int64  `gorm:"column:ha_epoch" json:"ha_epoch"`
	// HAWitness, on the primary, is who the pair's witness is: its
	// portitor-config (HAWitnessLocal) or one on a third host
	// (HAWitnessExternal), which opens the vote with HAWitnessSecret.
	HAWitness       string `gorm:"column:ha_witness" json:"ha_witness"`
	HAWitnessSecret string `gorm:"column:ha_witness_secret" json:"-"`
	// HAPreempt, on the primary, makes an active secondary hand over to
	// the primary when it is back (fwconfig.HA.Preempt).
	HAPreempt bool `gorm:"column:ha_preempt" json:"ha_preempt"` // the leaf's default is true; a gorm default would make false unwritable (confview.RowOf)
	// ConfigURL is the host's portitor-config as its HA peer reaches it,
	// pinned by ConfigFingerprint (its tls_cert): the secondary copies the
	// primary's configuration from there (replica.go).
	ConfigURL         string `json:"config_url"`
	ConfigFingerprint string `json:"config_fingerprint"`
}

// Witnesses of an HA pair (Firewall.HAWitness).
const (
	HAWitnessLocal    = "local"
	HAWitnessExternal = "external"
)

// Settings is a single row (ID 1).
type Settings struct {
	ID uint `gorm:"primaryKey" json:"id"`
	// ConfirmTimeout is the default commit-confirm window in seconds;
	// 0 applies without confirmation.
	ConfirmTimeout int `json:"confirm_timeout"`
	// WgEndpointHost is the public name/address road-warrior clients
	// connect to, for generated client configs.
	WgEndpointHost string `json:"wg_endpoint_host"`
	// CaptureRateKbps caps a packet capture's stream from the agent
	// (kbit/s); 0 is unlimited.
	CaptureRateKbps int `gorm:"default:1000" json:"capture_rate_kbps"`
	// WebCertificateID is the certificate (Certificates page) portitor-config
	// serves HTTPS with, when it serves HTTPS itself (tls_cert); nil
	// serves tls_cert.
	WebCertificateID *uint `json:"-"`
	// KeepDeployments and KeepDeploymentDays bound the deployment history:
	// the newest N, and those not older than that many days (0: no limit).
	KeepDeployments    int `json:"keep_deployments"`
	KeepDeploymentDays int `json:"keep_deployment_days"`
	// CommitComment asks for a comment and a reference at each commit.
	CommitComment bool `json:"commit_comment"`
	// VirtualFirewalls shows the Virtual firewalls and Links pages and
	// allows more than one instance; it can't be turned off while there are.
	VirtualFirewalls bool `json:"virtual_firewalls"`
	// TOTPDefault is the new user form's "Require two-factor login".
	TOTPDefault bool `gorm:"column:totp_default" json:"totp_default"`
	// DropIPOptionsInput and DropIPOptionsForward drop the IPv4 packets
	// with options to the firewall and through it, in every instance
	// (fwconfig.Instance.DropIPOptions).
	DropIPOptionsInput   bool `gorm:"column:drop_ip_options_input" json:"drop_ip_options_input"`
	DropIPOptionsForward bool `gorm:"column:drop_ip_options_forward" json:"drop_ip_options_forward"`
	// MaintenanceSchedule (cron, empty: by hand only), MaintenanceReboot
	// (never, if-required, always) and MaintenanceReleases (none, patch):
	// the maintenance runs, which upgrade the firewalls (web/maintenance.go).
	MaintenanceSchedule string `json:"maintenance_schedule"`
	MaintenanceReboot   string `json:"maintenance_reboot"`
	MaintenanceReleases string `json:"maintenance_releases"`
	// IntegrityCheck and IntegrityRenderedMinutes: whether and how often
	// the agents check the files they wrote (fwconfig.Integrity).
	IntegrityCheck           bool `json:"integrity_check"`
	IntegrityRenderedMinutes int  `json:"integrity_rendered_minutes"`
	IntegrityPackageHours    int  `json:"integrity_package_hours"`
	// LastCommit numbers the commits: the Revert snapshots and
	// Deployment.CommitID.
	LastCommit int64     `json:"last_commit"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Instance is a virtual router: its own network namespace, routing
// table, firewall, DNS and DHCP server.
type Instance struct {
	Base
	Name        string `gorm:"uniqueIndex" json:"name"`
	Description string `json:"description"`
	// IsDefault: the firewall's host itself (its root namespace); one per
	// firewall.
	IsDefault  bool `json:"is_default"`
	FirewallID uint `json:"firewall_id"`

	DnsUpstream   string     `json:"dns_upstream"` // fwconfig.Upstream*
	DnsForwarders StringList `json:"dns_forwarders"`
	// The host's own resolver (fwconfig.Resolver), the default instance only.
	ResolverServers     StringList `json:"resolver_servers"`
	ResolverFromDhcp    bool       `json:"resolver_from_dhcp"`
	DnsForwardMode      string     `json:"dns_forward_mode"` // fwconfig.ForwardFirst or ForwardOnly
	DnsAllowRecursion   StringList `json:"dns_allow_recursion"`
	DnsDnssecValidation string     `json:"dns_dnssec_validation"` // fwconfig.DNSSECValidationAuto or No
	// DNS query logging, and its filters (fwconfig.DNSQueryLog); clients
	// may name hosts/prefixes.
	DnsQueryLog        bool       `json:"dns_query_log"`
	DnsQueryLogClients StringList `json:"dns_query_log_clients"`
	DnsQueryLogNames   StringList `json:"dns_query_log_names"`
	DnsQueryLogTypes   StringList `json:"dns_query_log_types"`
	// DnsBlocklistAllow are domains no DnsBlocklist blocks, nor the names
	// below them (fwconfig.DNSServer.BlocklistAllow).
	DnsBlocklistAllow StringList `json:"dns_blocklist_allow"`
	// Nat64Prefix is the prefix of the NAT64 serving the instance's
	// clients; Dns64 synthesizes AAAA records in it, and an interface's
	// Xlat464 announces it.
	Nat64Prefix string `json:"nat64_prefix"`
	Dns64       bool   `json:"dns64"`
	// Nat64 translates the prefix to IPv4 here (Jool), from Nat64Pool4's
	// IPv4 prefixes, or the outgoing interface's address when empty.
	Nat64      bool       `json:"nat64"`
	Nat64Pool4 StringList `json:"nat64_pool4"`
	// BfdDetectMultiplier, BfdReceiveInterval and BfdTransmitInterval (ms)
	// are the timers of the BFD interfaces that set none; 0: FRR's (3,
	// 300, 300).
	BfdDetectMultiplier int `json:"bfd_detect_multiplier"`
	BfdReceiveInterval  int `json:"bfd_receive_interval"`
	BfdTransmitInterval int `json:"bfd_transmit_interval"`
	// NtpEnabled runs chrony with NtpServers as its time sources; it
	// answers clients in NtpAllow (any when empty, hosts/prefixes by name)
	// on the interfaces with NtpServe.
	NtpEnabled bool                         `json:"ntp_enabled"`
	NtpServers JSONList[fwconfig.NTPServer] `json:"ntp_servers"`
	NtpAllow   StringList                   `json:"ntp_allow"`
	// SnmpEnabled runs snmpd, read-only, answering clients in SnmpAllow
	// (any when empty, hosts/prefixes by name) on the interfaces with
	// SnmpServe, with the SNMPv2c SnmpCommunity (none when empty) and the
	// instance's SnmpUsers (SNMPv3).
	SnmpEnabled  bool       `json:"snmp_enabled"`
	SnmpLocation string     `json:"snmp_location"`
	SnmpContact  string     `json:"snmp_contact"`
	SnmpAllow    StringList `json:"snmp_allow"`
	// SnmpCommunity is a secret (px:secret).
	SnmpCommunity string `json:"-"`
	// IdsEnabled runs Suricata as an intrusion detection system on the
	// connections of the accept rules with Ids, reporting alerts;
	// IdsHomeNet are the networks the rules protect (empty: the
	// interfaces' prefixes).
	IdsEnabled bool       `json:"ids_enabled"`
	IdsHomeNet StringList `json:"ids_home_net"`
	// AppFailClosed drops the rules with applications' connections while
	// Suricata doesn't run.
	AppFailClosed bool `json:"app_fail_closed"`
	// IdsRulesetURL is the firewall's: the host's row alone has it. A
	// task of kind ids-ruleset downloads it again.
	IdsRulesetURL string `gorm:"column:ids_ruleset_url" json:"ids_ruleset_url"`
	// AcmeProxyEnabled runs an ACME server for the hosts behind the
	// firewall on AcmeProxyPort of the interfaces with AcmeProxyServe,
	// presenting AcmeProxyCertificateID (self-signed when nil); it gets
	// their certificates from AcmeProxyCa (an ACME CA name or directory
	// URL) by DNS-01 or HTTP-01, as its AcmeProxyPolicies allow.
	AcmeProxyEnabled       bool   `json:"acme_proxy_enabled"`
	AcmeProxyPort          int    `json:"acme_proxy_port"`
	AcmeProxyCa            string `json:"acme_proxy_ca"`
	AcmeProxyEmail         string `json:"acme_proxy_email"`
	AcmeProxyCertificateID *uint  `json:"acme_proxy_certificate_id"`

	DhcpEnabled    bool   `json:"dhcp_enabled"`
	DhcpDomainName string `json:"dhcp_domain_name"`
	DhcpLeaseTime  int    `json:"dhcp_lease_time"`

	// DnsRateLimit, DhcpRateLimit and NtpRateLimit police what comes in to
	// those servers (fwconfig.ServiceRateLimit) with the instance's rate
	// limit of that service (RateLimit.Service).
	DnsRateLimit  bool `json:"dns_rate_limit"`
	DhcpRateLimit bool `json:"dhcp_rate_limit"`
	NtpRateLimit  bool `json:"ntp_rate_limit"`

	// LogDrops lists the filter chains whose policy drops are logged,
	// LogInvalid those whose invalid packet drops are, and LogAuto the auto
	// input rules (by service) whose matches are.
	LogDrops   StringList `json:"log_drops"`
	LogInvalid StringList `json:"log_invalid"`
	LogAuto    StringList `json:"log_auto"`
}

// InterfaceZone is a named group of zero or more interfaces of an
// instance, by name (link ends included). Rules and NAT rules list
// interface and interface zone names.
type InterfaceZone struct {
	Base
	InstanceID  uint       `json:"instance_id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Interfaces  StringList `json:"interfaces"`
}

type Interface struct {
	Base
	InstanceID uint   `json:"instance_id"`
	Name       string `json:"name"`
	// Label is a short name the GUI shows before the interface name.
	Label       string     `json:"label"`
	Kind        string     `json:"kind"`
	Description string     `json:"description"`
	Enabled     bool       `json:"enabled"`
	Parent      string     `json:"parent"`
	VlanID      int        `json:"vlan_id"`
	Members     StringList `json:"members"`
	Mtu         int        `json:"mtu"`
	Ipv4Mode    string     `json:"ipv4_mode"`
	// Addresses are the interface's static addresses in CIDR form with a
	// host part (192.168.1.1/24, fd00:1::1/64), IPv4 and IPv6 mixed.
	Addresses StringList `json:"addresses"`
	// PeerAddresses are the HA secondary's static addresses in place of
	// Addresses, one each, in the same prefixes, on the management
	// interface: all else is the same on both hosts. The HA link has
	// neither: its addresses are link-local by node
	// (fwconfig.HALinkAddress).
	PeerAddresses StringList `json:"peer_addresses"`
	// HaRole (leaf cluster-role) makes it one of a firewall cluster's own
	// two links: ClusterLink or fwconfig.HARoleManagement; HaGateway is the
	// management one's gateway.
	HaRole    string `gorm:"column:ha_role" json:"ha_role"`
	HaGateway string `gorm:"column:ha_gateway" json:"ha_gateway"`
	// HaMonitor counts the carrier of a traffic interface on a pair: the
	// standby takes over when it has more of them up.
	HaMonitor    bool `gorm:"column:ha_monitor;default:true" json:"ha_monitor"`
	Ipv6AcceptRA bool `gorm:"column:ipv6_accept_ra" json:"ipv6_accept_ra"`
	// Dhcpv6 runs a DHCPv6 client; Dhcpv6Pd also asks for a delegated
	// prefix, of Dhcpv6PdLength bits (0: the server chooses).
	Dhcpv6         bool `gorm:"column:dhcpv6" json:"dhcpv6"`
	Dhcpv6Pd       bool `gorm:"column:dhcpv6_pd" json:"dhcpv6_pd"`
	Dhcpv6PdLength int  `gorm:"column:dhcpv6_pd_length" json:"dhcpv6_pd_length"`
	// DelegatedDhcp serves DHCPv6 in the /64 of each of the interface's
	// addresses in a delegated prefix (<wan0>:2000::1/64), from
	// DelegatedRangeStart to DelegatedRangeEnd: host parts, the low 64
	// bits ("::1000"); empty is reservations only. DelegatedSlaac lets
	// clients pick their own addresses there too (the RA's A flag).
	DelegatedDhcp       bool   `gorm:"column:delegated_dhcp" json:"delegated_dhcp"`
	DelegatedRangeStart string `gorm:"column:delegated_range_start" json:"delegated_range_start"`
	DelegatedRangeEnd   string `gorm:"column:delegated_range_end" json:"delegated_range_end"`
	DelegatedSlaac      bool   `gorm:"column:delegated_slaac;default:true" json:"delegated_slaac"`
	// DhcpNoDefaultRoute ignores the router of the DHCP lease.
	DhcpNoDefaultRoute bool `json:"dhcp_no_default_route"`
	// DnsListen makes the instance's DNS server answer on this interface.
	DnsListen bool `json:"dns_listen"`
	// DnsFromDhcp: with DNS upstream dhcp, the DNS servers of this
	// interface's DHCP lease are the forwarders. At most one per instance.
	DnsFromDhcp bool `json:"dns_from_dhcp"`
	// Lldp sends LLDP on the interface and lists its LLDP neighbours
	// (physical, VLAN and bridge interfaces).
	Lldp bool `gorm:"column:lldp" json:"lldp"`
	// Xlat464 announces the instance's NAT64 prefix in the interface's
	// router advertisements (PREF64), for clients with a 464XLAT CLAT.
	Xlat464 bool `gorm:"column:xlat464" json:"xlat464"`
	// NtpServe answers NTP clients on this interface (Instance.NtpAllow).
	NtpServe bool `json:"ntp_serve"`
	// SnmpServe answers SNMP requests on this interface (Instance.SnmpAllow).
	SnmpServe bool `json:"snmp_serve"`
	// AcmeProxyServe answers ACME clients on this interface
	// (Instance.AcmeProxyEnabled).
	AcmeProxyServe bool `json:"acme_proxy_serve"`
	// ShapeEgress and ShapeIngress shape what the interface sends and
	// receives with CAKE, in Mbit/s; 0 is not shaped.
	ShapeEgress  int `json:"shape_egress"`
	ShapeIngress int `json:"shape_ingress"`
	// MssClamp lowers the MSS of the forwarded TCP SYNs through the
	// interface to MssClampValue (0: from the route's MTU); Rpf drops what
	// comes in from a source not routed back by it (fwconfig.Interface).
	MssClamp      bool `json:"mss_clamp"`
	MssClampValue int  `json:"mss_clamp_value"`
	Rpf           bool `gorm:"column:rpf" json:"rpf"`

	WgPrivateKey string `json:"-"`
	WgPublicKey  string `json:"wg_public_key"`
	WgListenPort int    `json:"wg_listen_port"`
	// WgEndpoint (host:port) and WgKeepalive go into generated client
	// configs. An empty endpoint falls back to Settings.WgEndpointHost
	// and the listen port.
	WgEndpoint  string `json:"wg_endpoint"`
	WgKeepalive int    `json:"wg_keepalive"`

	// A 6in4 tunnel's server (IPv4) and local address (empty: any).
	TunnelRemote string `json:"tunnel_remote"`
	TunnelLocal  string `json:"tunnel_local"`
	// TunnelDefaultRoute routes IPv6 (::/0) through the tunnel.
	TunnelDefaultRoute bool `json:"tunnel_default_route"`
	// The Hurricane Electric tunnel broker account that keeps the tunnel's
	// endpoint up to date; an empty HeTunnelID is none. HeUpdateKey is a
	// secret (px:secret).
	HeTunnelID  string `gorm:"column:he_tunnel_id" json:"he_tunnel_id"`
	HeUsername  string `json:"he_username"`
	HeUpdateKey string `json:"-"`

	// A VXLAN's VNI, local VTEP address, underlay interface (empty: as
	// routed), UDP port (0: 4789) and remote VTEPs (fwconfig.VXLAN).
	VxlanVni     uint32     `json:"vxlan_vni"`
	VxlanLocal   string     `json:"vxlan_local"`
	VxlanDevice  string     `json:"vxlan_device"`
	VxlanPort    int        `json:"vxlan_port"`
	VxlanRemotes StringList `json:"vxlan_remotes"`
	// Vrf is the name of the VRF the interface is in; "" is main.
	Vrf string `json:"vrf"`

	// An OpenVPN server's (fwconfig.OpenVPN): mode, port, the interface
	// clients come in on (empty: any), the TCP tunnel's addresses in the
	// adaptive mode (Addresses are then the UDP tunnel's) and its
	// certificate. Its users are
	// the directory's, with OvpnRequireRole only the members of OvpnRoleID
	// (none when the role is gone). OvpnTlsCrypt is the static key, a secret
	// generated here that clients get in their config. OvpnHost is the
	// name clients connect to. OvpnTwoFactor asks for a TOTP code too
	// (fwconfig.VPNTwoFactors).
	OvpnMode            string     `json:"ovpn_mode"`
	OvpnPort            int        `json:"ovpn_port"`
	OvpnListen          string     `json:"ovpn_listen"`
	OvpnTcpAddresses    StringList `json:"ovpn_tcp_addresses"`
	OvpnCertificateID   *uint      `json:"ovpn_certificate_id"`
	OvpnTlsCrypt        string     `json:"-"`
	OvpnRequireRole     bool       `json:"ovpn_require_role"`
	OvpnRoleID          *uint      `json:"ovpn_role_id"`
	OvpnRoutes          StringList `json:"ovpn_routes"`
	OvpnRedirectGateway bool       `json:"ovpn_redirect_gateway"`
	OvpnDns             StringList `json:"ovpn_dns"`
	OvpnDnsDomain       string     `json:"ovpn_dns_domain"`
	OvpnClientToClient  bool       `json:"ovpn_client_to_client"`
	OvpnHost            string     `json:"ovpn_host"`
	OvpnTwoFactor       string     `json:"ovpn_two_factor"`

	// An IPsec tunnel's (fwconfig.IPsec): the underlay interface, this
	// end's address and identity, proposals and timers, and the peer
	// (address, identity, authentication by IpsecPsk, a secret, or by the
	// certificate IpsecCertificateID and the firewall CA IpsecPeerCa, by
	// name), traffic selectors and when it starts.
	IpsecUnderlay      string     `json:"ipsec_underlay"`
	IpsecLocalAddress  string     `json:"ipsec_local_address"`
	IpsecLocalId       string     `json:"ipsec_local_id"`
	IpsecIkeProposals  StringList `json:"ipsec_ike_proposals"`
	IpsecEspProposals  StringList `json:"ipsec_esp_proposals"`
	IpsecIkeLifetime   int        `json:"ipsec_ike_lifetime"`
	IpsecChildLifetime int        `json:"ipsec_child_lifetime"`
	IpsecDpdDelay      int        `json:"ipsec_dpd_delay"`
	IpsecForceEncap    bool       `json:"ipsec_force_encap"`
	IpsecPeerAddress   string     `json:"ipsec_peer_address"`
	IpsecRemoteId      string     `json:"ipsec_remote_id"`
	IpsecAuth          string     `json:"ipsec_auth"`
	IpsecPsk           string     `json:"-"`
	IpsecCertificateID *uint      `json:"ipsec_certificate_id"`
	IpsecPeerCa        string     `json:"ipsec_peer_ca"`
	IpsecLocalTs       StringList `json:"ipsec_local_ts"`
	IpsecRemoteTs      StringList `json:"ipsec_remote_ts"`
	IpsecStart         string     `json:"ipsec_start"`
	// A remote-access tunnel's (IpsecMode remote-access): the server's
	// certificate, the logins offered (password, user certificates signed
	// by the firewall CA IpsecRaClientCa), who may log in (as OpenVPN's
	// Ovpn*Role and OvpnTwoFactor), and the clients' DNS and routes.
	IpsecMode              string     `json:"ipsec_mode"`
	IpsecRaCertificateID   *uint      `json:"ipsec_ra_certificate_id"`
	IpsecRaPassword        bool       `json:"ipsec_ra_password"`
	IpsecRaCertificates    bool       `json:"ipsec_ra_certificates"`
	IpsecRaMschapv2        bool       `json:"ipsec_ra_mschapv2"`
	IpsecRaClientCa        string     `json:"ipsec_ra_client_ca"`
	IpsecRaRequireRole     bool       `json:"ipsec_ra_require_role"`
	IpsecRaRoleID          *uint      `json:"ipsec_ra_role_id"`
	IpsecRaTwoFactor       string     `json:"ipsec_ra_two_factor"`
	IpsecRaDns             StringList `json:"ipsec_ra_dns"`
	IpsecRaRoutes          StringList `json:"ipsec_ra_routes"`
	IpsecRaRedirectGateway bool       `json:"ipsec_ra_redirect_gateway"`
	IpsecRaHost            string     `json:"ipsec_ra_host"`
}

// LdapServer is an OpenLDAP or Active Directory server of the directory
// (Admin → Directory): logins try the enabled ones in Position order for a
// user the firewall doesn't have, or has from a server. The bind password
// is write-only: NewBindPassword sets it (empty keeps it),
// ClearBindPassword removes it.
type LdapServer struct {
	Base
	Position          int    `json:"position"`
	Name              string `json:"name"`
	Description       string `json:"description"`
	Enabled           bool   `json:"enabled"`
	ServerType        string `json:"server_type"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	TlsMode           string `json:"tls_mode"`
	SkipTlsVerify     bool   `json:"skip_tls_verify"`
	CaCert            string `json:"ca_cert"`
	BindDn            string `json:"bind_dn"`
	BindPassword      string `json:"-"`
	NewBindPassword   string `gorm:"-" json:"new_bind_password,omitempty"`
	ClearBindPassword bool   `gorm:"-" json:"clear_bind_password,omitempty"`
	HasBindPassword   bool   `gorm:"-" json:"has_bind_password"`
	BaseDn            string `json:"base_dn"`
	// UserFilter finds the user, %s the name; AttrEmail, AttrDisplayName
	// and AttrGroups are read from the entry for the local copy. Empty:
	// the server type's defaults (ldapauth.Config.WithDefaults).
	UserFilter      string `json:"user_filter"`
	AttrEmail       string `json:"attr_email"`
	AttrDisplayName string `json:"attr_display_name"`
	AttrGroups      string `json:"attr_groups"`
	// MachineAccount, its password (write-only, as the bind password) and
	// domain: Active Directory's computer account that checks MS-CHAPv2
	// logins over NETLOGON (IPsec remote access).
	MachineAccount       string `json:"machine_account"`
	MachinePassword      string `json:"-"`
	NewMachinePassword   string `gorm:"-" json:"new_machine_password,omitempty"`
	ClearMachinePassword bool   `gorm:"-" json:"clear_machine_password,omitempty"`
	HasMachinePassword   bool   `gorm:"-" json:"has_machine_password"`
	MachineDomain        string `json:"machine_domain"`
}

// Server is the server as the document holds it, defaults filled in.
func (l *LdapServer) Server() fwconfig.LDAPServer {
	c := l.Config().WithDefaults()
	return fwconfig.LDAPServer{
		Name: l.Name, ServerType: c.ServerType, Host: c.Host, Port: c.Port, TLSMode: c.TLSMode, SkipTLSVerify: c.SkipTLSVerify,
		CACert: c.CACert, BindDN: c.BindDN, BindPassword: c.BindPassword, BaseDN: c.BaseDN, UserFilter: c.UserFilter, AttrGroups: c.AttrGroups,
		MachineAccount: l.MachineAccount, MachinePassword: l.MachinePassword, MachineDomain: l.MachineDomain,
	}
}

// Config is the server as ldapauth takes it.
func (l *LdapServer) Config() ldapauth.Config {
	return ldapauth.Config{
		Host: l.Host, Port: l.Port, TLSMode: l.TlsMode, SkipTLSVerify: l.SkipTlsVerify, CACert: l.CaCert, ServerType: l.ServerType,
		BindDN: l.BindDn, BindPassword: l.BindPassword, BaseDN: l.BaseDn, UserFilter: l.UserFilter,
		AttrEmail: l.AttrEmail, AttrDisplayName: l.AttrDisplayName, AttrGroups: l.AttrGroups,
	}
}

// LdapRoleMapping makes the members of a directory group (by DN) members
// of a role at Level, synced at each of their logins.
type LdapRoleMapping struct {
	Base
	GroupDn string `json:"group_dn"`
	RoleID  uint   `json:"role_id"`
	Level   string `json:"level"`
}

// LDAPPassword is the password hash of a user from a directory server:
// their password is the server's.
const LDAPPassword = "@LDAP"

type WgPeer struct {
	Base
	InterfaceID  uint       `json:"interface_id"`
	Name         string     `json:"name"`
	Description  string     `json:"description"`
	Enabled      bool       `json:"enabled"`
	PublicKey    string     `json:"public_key"`
	PresharedKey string     `json:"-"`
	Endpoint     string     `json:"endpoint"`
	AllowedIPs   StringList `gorm:"column:allowed_ips" json:"allowed_ips"`
	// Networks behind a site peer: routed through the interface.
	Networks  StringList `json:"networks"`
	Keepalive int        `json:"keepalive"`
	// ClientPrivateKey is kept only when the key pair was generated
	// here, so a complete client config can be exported.
	ClientPrivateKey string `json:"-"`
}

// Link is a point-to-point connection between two instances (veth pair).
type Link struct {
	Base
	Name        string     `gorm:"uniqueIndex" json:"name"`
	Description string     `json:"description"`
	InstanceAID uint       `gorm:"column:instance_a_id" json:"instance_a_id"`
	InterfaceA  string     `gorm:"column:interface_a" json:"interface_a"`
	AddressesA  StringList `gorm:"column:addresses_a" json:"addresses_a"`
	InstanceBID uint       `gorm:"column:instance_b_id" json:"instance_b_id"`
	InterfaceB  string     `gorm:"column:interface_b" json:"interface_b"`
	AddressesB  StringList `gorm:"column:addresses_b" json:"addresses_b"`
}

type Route struct {
	Base
	InstanceID  uint   `json:"instance_id"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	InterfaceID *uint  `json:"interface_id"`
	Metric      int    `json:"metric"`
	// VrfID puts the route in that VRF's table (fwconfig.Route.VRF).
	VrfID *uint `json:"vrf_id"`
	// Bfd: withdrawn while the BFD session to the gateway is down, when
	// the gateway's interface has BFD (fwconfig.Route.BFD).
	Bfd         bool   `json:"bfd"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

// PolicyRoute routes the forwarded traffic it matches by a gateway and/or
// interface of its own (fwconfig.PolicyRoute); with neither it is an
// exception that keeps the main table. The instance's are tried by
// Position. The lists hold names, as a rule's do.
type PolicyRoute struct {
	Base
	InstanceID   uint       `json:"instance_id"`
	Position     int        `json:"position"`
	InInterfaces StringList `json:"in_interfaces"`
	Family       string     `json:"family"`
	SrcAddrs     StringList `json:"src_addrs"`
	DstAddrs     StringList `json:"dst_addrs"`
	Services     StringList `json:"services"`
	// Gateway is an address or a host's name (one address per IP
	// version); "" is none.
	Gateway     string `json:"gateway"`
	InterfaceID *uint  `json:"interface_id"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

// PortName is a custom port name NAT port fields take next to the built-in
// ones (fwconfig.Services); the builder writes its number.
type PortName struct {
	Base
	Name        string `gorm:"uniqueIndex" json:"name"`
	Port        int    `json:"port"`
	Description string `json:"description"`
}

// StaticNeighbour is a permanent ARP (IPv4 Address) or ND (IPv6) entry on
// an interface (fwconfig.StaticNeighbour). Disabled, it is left out.
type StaticNeighbour struct {
	Base
	InstanceID  uint   `json:"instance_id"`
	InterfaceID uint   `json:"interface_id"`
	Address     string `json:"address"`
	MAC         string `json:"mac" gorm:"column:mac"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

type Rule struct {
	Base
	InstanceID uint   `json:"instance_id"`
	Position   int    `json:"position"`
	Chain      string `json:"chain"`
	// Kind is empty for a rule, RuleKindComment for a comment row or
	// RuleKindGroup for a group section heading; both keep their text in
	// Description and only annotate the list. A group holds the rows below
	// it up to the next group (the GUI folds them).
	Kind string `json:"kind"`
	// InInterfaces and OutInterfaces hold interface and interface zone
	// names of the instance; empty matches any.
	InInterfaces  StringList `json:"in_interfaces"`
	OutInterfaces StringList `json:"out_interfaces"`
	Family        string     `json:"family"`
	SrcAddrs      StringList `json:"src_addrs"`
	DstAddrs      StringList `json:"dst_addrs"`
	// Services holds names of services (custom or predefined); empty
	// matches any protocol.
	Services StringList `json:"services"`
	Action   string     `json:"action"`
	Log      bool       `json:"log"`
	// Ids has the virtual firewall's IDS inspect the connections this
	// accept rule lets in.
	Ids bool `json:"ids"`
	// Applications match the connection's application protocol
	// (fwconfig.Applications); OnUnknown is what an unidentified one gets.
	Applications StringList `json:"applications"`
	OnUnknown    string     `json:"on_unknown"`
	// RateLimit names one of the instance's rate limits; empty is none.
	RateLimit string `json:"rate_limit"`
	// SynProxy answers a forward accept rule's TCP handshakes with SYN
	// cookies (fwconfig.SynProxy); SynProxyMSS 0 is the default.
	SynProxy       bool   `json:"syn_proxy"`
	SynProxyMSS    int    `json:"syn_proxy_mss" gorm:"column:syn_proxy_mss"`
	SynProxyWScale int    `json:"syn_proxy_wscale" gorm:"column:syn_proxy_wscale"`
	Enabled        bool   `json:"enabled"`
	Description    string `json:"description"`
}

// RateLimit limits the traffic of the rules that name it
// (fwconfig.RateLimit).
type RateLimit struct {
	Base
	InstanceID  uint   `json:"instance_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Rate        int    `json:"rate"`
	Unit        string `json:"unit"` // "" (packets), bytes, kbytes, mbytes, kbit, mbit
	Per         string `json:"per"`
	Burst       int    `json:"burst"`
	PerSource   bool   `json:"per_source"`
	// Connections polices all the traffic of the connections the rules
	// accept, and drops what is over the limit (fwconfig.RateLimit).
	Connections bool `json:"connections"`
	// Shape queues the traffic of those connections to the rate instead.
	Shape bool `json:"shape"`
	// Service, when set, makes it the rate limit of that service of the
	// instance (dns, dhcp, ntp; serviceRateLimits in web), which it
	// polices with while switched on there; the API can't change it.
	Service string `json:"service"`
}

// Rule kinds besides a rule ("").
const (
	RuleKindComment = "comment" // a comment row between rules
	RuleKindGroup   = "group"   // a group section heading
)

// IsNote reports whether r is a comment row or group heading rather than a
// rule.
func (r Rule) IsNote() bool {
	return r.Kind == RuleKindComment || r.Kind == RuleKindGroup
}

type NatRule struct {
	Base
	InstanceID    uint       `json:"instance_id"`
	Position      int        `json:"position"`
	Kind          string     `json:"kind"`
	InInterfaces  StringList `json:"in_interfaces"`
	OutInterfaces StringList `json:"out_interfaces"`
	Protocol      string     `json:"protocol"`
	SrcAddrs      StringList `json:"src_addrs"`
	DstAddrs      StringList `json:"dst_addrs"`
	DstPorts      string     `json:"dst_ports"`
	ToAddr        string     `json:"to_addr"`
	ToPort        int        `json:"to_port"`
	Hairpin       bool       `json:"hairpin"`
	Enabled       bool       `json:"enabled"`
	Description   string     `json:"description"`
}

// IpamPrefix is a node in the prefix tree. Parent/child relations are not
// stored; they follow from CIDR containment within an instance.
type IpamPrefix struct {
	Base
	InstanceID uint `json:"instance_id"`
	// VrfID is the VRF the prefix is in; nil is main.
	VrfID          *uint      `json:"vrf_id"`
	Prefix         string     `json:"prefix"`
	Description    string     `json:"description"`
	DhcpEnabled    bool       `json:"dhcp_enabled"`
	DhcpRangeStart string     `json:"dhcp_range_start"`
	DhcpRangeEnd   string     `json:"dhcp_range_end"`
	DhcpGateway    string     `json:"dhcp_gateway"`
	DhcpDnsServers StringList `json:"dhcp_dns_servers"`
	// RaEnabled sends IPv6 router advertisements for the prefix on the
	// interface that has an address in it; RaSlaac lets clients pick
	// their own address (/64 only).
	RaEnabled bool `json:"ra_enabled"`
	RaSlaac   bool `json:"ra_slaac"`
}

// AddressObject is a named host or prefix. Its name can stand in for
// addresses wherever an address list is entered; the builder expands it.
// Addresses may mix IPv4 and IPv6 (a host with both, say).
type AddressObject struct {
	Base
	Name        string     `gorm:"uniqueIndex" json:"name"`
	Addresses   StringList `json:"addresses"`
	Description string     `json:"description"`
	FolderID    *uint      `json:"folder_id"`
}

// AddressList is a named list of addresses, prefixes and the names of
// hosts (AddressObject) or other address lists, which it holds as they
// change. Its name is unique among hosts and address lists together, so
// address fields refer to either by plain name. A filter rule using one
// matches it as an nftables set; anywhere else it is expanded.
type AddressList struct {
	Base
	Name        string     `gorm:"uniqueIndex" json:"name"`
	Entries     StringList `json:"entries"`
	Description string     `json:"description"`
	FolderID    *uint      `json:"folder_id"`
}

// ObjectFolder is a folder in the GUI for hosts (AddressObject.FolderID),
// address lists (AddressList.FolderID) or IP lists (IpList.FolderID), by
// Kind. Folders nest (ParentID, nil at
// the top) and mean nothing to the firewall.
type ObjectFolder struct {
	Base
	Kind     string `json:"kind"` // ObjectFolder*
	ParentID *uint  `json:"parent_id"`
	Name     string `json:"name"`
}

// Kinds of ObjectFolder.
const (
	ObjectFolderHosts        = "hosts"
	ObjectFolderAddressLists = "address_lists"
	ObjectFolderIpLists      = "ip_lists"
)

// Service is a named protocol match that rules refer to by name, next to
// the predefined ones (netobj.Predefined); the builder expands the names.
// Type says which fields apply: Ports (tcp, udp, sctp), IcmpType and
// IcmpCode (icmp, icmp6), or IpProtocol (ip).
type Service struct {
	Base
	Name        string          `gorm:"uniqueIndex" json:"name"`
	Description string          `json:"description"`
	Type        string          `json:"type"`
	Ports       ServicePortList `json:"ports"`
	// IcmpType is an ICMP or ICMPv6 type name and IcmpCode its code;
	// empty or nil matches any.
	IcmpType string `json:"icmp_type"`
	IcmpCode *int   `json:"icmp_code"`
	// IpProtocol is an IP protocol number; 0 matches any.
	IpProtocol int `json:"ip_protocol"`
}

// Service types.
const (
	ServiceTypePorts = "tcp/udp/sctp"
	ServiceTypeICMP  = "icmp"
	ServiceTypeICMP6 = "icmp6"
	ServiceTypeIP    = "ip"
)

// IpamAddress is a single address. With DnsName it gets an A/AAAA record;
// with Mac also a DHCP reservation. The firewall's own addresses are
// configured on the interface (Interface.Addresses).
type IpamAddress struct {
	Base
	InstanceID uint `json:"instance_id"`
	// VrfID is the VRF the address is in; nil is main.
	VrfID       *uint  `json:"vrf_id"`
	Address     string `json:"address"`
	DnsName     string `json:"dns_name"`
	Mac         string `json:"mac"`
	Description string `json:"description"`
}

type DnsZone struct {
	Base
	InstanceID uint   `json:"instance_id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	// DnsTemplateID nil: built-in SOA and NS (localhost).
	DnsTemplateID *uint  `json:"dns_template_id"`
	Description   string `json:"description"`
	// Forwarders: the DNS servers of a forward-only zone (addresses or
	// named hosts).
	Forwarders StringList `json:"forwarders"`
}

// DnsBlocklist is a list of domains the instance's DNS server does not
// resolve (fwconfig.DNSBlocklist), which the agent downloads from Urls.
type DnsBlocklist struct {
	Base
	InstanceID  uint       `json:"instance_id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Enabled     bool       `json:"enabled"`
	Urls        StringList `json:"urls"`
	// AuthKey fills {key} in the URLs; a secret (px:secret).
	AuthKey string `json:"-"`
	Action  string `json:"action"`  // fwconfig.Blocklist*
	Refresh int    `json:"refresh"` // minutes between downloads
}

// DnsSoaTemplate is a virtual firewall's SOA template, or the firewall's
// (InstanceID 0: a top-level dns-soa-template, for every virtual
// firewall). Minimum is the SOA minimum (negative-caching TTL); the serial
// is dnsmgr2's.
type DnsSoaTemplate struct {
	Base
	InstanceID uint   `json:"instance_id"`
	Name       string `json:"name"`
	Mname      string `json:"mname"`
	Rname      string `json:"rname"`
	Refresh    int64  `json:"refresh"`
	Retry      int64  `json:"retry"`
	Expire     int64  `json:"expire"`
	Minimum    int64  `json:"minimum"`
}

// DnsDnssecPolicy is a virtual firewall's DNSSEC policy, or the
// firewall's (InstanceID 0), as a DnsSoaTemplate.
type DnsDnssecPolicy struct {
	Base
	InstanceID               uint   `json:"instance_id"`
	Name                     string `json:"name"`
	KskLifetime              string `json:"ksk_lifetime"`
	KskAlgorithm             string `json:"ksk_algorithm"`
	ZskLifetime              string `json:"zsk_lifetime"`
	ZskAlgorithm             string `json:"zsk_algorithm"`
	PurgeKeys                string `json:"purge_keys"`
	SignaturesValidity       string `json:"signatures_validity"`
	SignaturesValidityDnskey string `gorm:"column:signatures_validity_dnskey" json:"signatures_validity_dnskey"`
	SignaturesRefresh        string `json:"signatures_refresh"`
}

// DnsTemplate is a zone template: SOA, default TTL, apex NS and an
// optional DNSSEC policy. A virtual firewall's uses its own SOA template
// and policy or the firewall's; the firewall's (InstanceID 0, for every
// virtual firewall's zones) only the firewall's.
type DnsTemplate struct {
	Base
	InstanceID     uint              `json:"instance_id"`
	Name           string            `json:"name"`
	SoaTemplateID  uint              `json:"soa_template_id"`
	DefaultTtl     int64             `json:"default_ttl"`
	DnssecPolicyID *uint             `json:"dnssec_policy_id"`
	Nameservers    DnsNameserverList `json:"nameservers"`
	Description    string            `json:"description"`
}

// DnsRecord is one row of a zone's record grid, in Rank order. Type
// COMMENT (text in Value) and $DOMAIN (a subdomain in Name, applied to the
// rows below it) are editor-only; see builder.RecordName.
type DnsRecord struct {
	Base
	ZoneID      uint   `json:"zone_id"`
	Rank        int    `json:"rank"`
	Name        string `json:"name"`
	Ttl         int64  `json:"ttl"`
	Type        string `json:"type"`
	Value       string `json:"value"`
	Mac         string `json:"mac"`
	Description string `json:"description"`
}

// Editor-only record types.
const (
	DnsRecordComment = "COMMENT"
	DnsRecordDomain  = "$DOMAIN"
)

// DyndnsClient (a DNS update client) keeps DyndnsRecords in step with the
// addresses of an interface of its instance: on the nameserver Server by
// RFC 2136 UPDATE, or through the API of a DNS hosting Provider.
type DyndnsClient struct {
	Base
	InstanceID  uint   `json:"instance_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	InterfaceID uint   `json:"interface_id"`
	// Provider is a fwconfig.DNSProviders name.
	Provider string `json:"provider"`
	// ProviderSettings are the provider's fields, secrets included (the
	// provider-setting list's values are secrets).
	ProviderSettings StringMap `json:"-"`
	Server           string    `json:"server"`
	Zone             string    `json:"zone"`
	TsigName         string    `json:"tsig_name"`
	TsigAlgorithm    string    `json:"tsig_algorithm"`
	// TsigSecret is a secret (px:secret).
	TsigSecret     string `json:"-"`
	RetryInterval  int    `json:"retry_interval"`
	VerifyInterval int    `json:"verify_interval"`
}

// Certificate is a TLS certificate the agent gets from an ACME CA (Let's
// Encrypt) and renews, the CA's HTTP-01 requests coming in on Interface;
// or one imported with its key (Source fwconfig.CertSourceImport), which
// has no ACME settings and no interface.
type Certificate struct {
	Base
	InstanceID  uint   `json:"instance_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	Source      string `json:"source"`
	// Domains of an imported certificate are its SANs, read from it.
	Domains    StringList `json:"domains"`
	CommonName string     `json:"common_name"`
	Email      string     `json:"email"`
	// Ca is a fwconfig.ACMECAs name or an ACME directory URL.
	Ca        string `json:"ca"`
	KeyType   string `json:"key_type"`
	Challenge string `json:"challenge"`
	// InterfaceID is HTTP-01's, DyndnsClientID DNS-01's: the DNS update
	// client whose provider writes the TXT records.
	InterfaceID    *uint `json:"interface_id"`
	DyndnsClientID *uint `json:"dyndns_client_id"`
	// FullChain and PrivKey are an imported certificate's PEM chain and
	// key, a secret (px:secret).
	FullChain string `json:"fullchain"`
	PrivKey   string `json:"-"`
}

// DyndnsRecord is a record a DyndnsClient maintains. A/AAAA without Value
// follow the interface; TXT without Value holds the last update time.
type DyndnsRecord struct {
	Base
	ClientID    uint   `json:"client_id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Ttl         int    `json:"ttl"`
	Value       string `json:"value"`
	Description string `json:"description"`
}

// IpList is an address list the agent downloads (fwconfig.IPList). Rules
// use it by name as "@name" in their address lists.
type IpList struct {
	Base
	Name        string `gorm:"uniqueIndex" json:"name"`
	Description string `json:"description"`
	Source      string `json:"source"` // fwconfig.IPList*
	FolderID    *uint  `json:"folder_id"`
	Url         string `json:"url"`
	Username    string `json:"username"`
	// Countries are ISO 3166-1 alpha-2 codes (source country).
	Countries StringList `json:"countries"`
	// Password and ApiKey are secrets (px:secret).
	Password string `json:"-"`
	ApiKey   string `json:"-"`
}

// Task runs on the firewall on a cron schedule (fwconfig.Task): it
// downloads IpListID, or runs Command as the agent's console user.
type Task struct {
	Base
	Name        string `gorm:"uniqueIndex" json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	Schedule    string `json:"schedule"`
	Kind        string `json:"kind"` // fwconfig.Task*
	IpListID    *uint  `json:"ip_list_id"`
	Command     string `json:"command"`
	// FirewallID is the firewall the task runs on.
	FirewallID uint `json:"firewall_id"`
	Timeout    int  `json:"timeout"` // seconds; 0 is the default
}

// MaintenanceRun is a maintenance run (web/maintenance.go): the firewalls
// upgraded one at a time, each through its phases, kept in a file so that
// a run goes on after portitor-config restarts with its host.
type MaintenanceRun struct {
	ID       int64      `json:"id"`
	State    string     `json:"state"` // running, succeeded, failed
	User     string     `json:"user"`  // who started it; "schedule" for the schedule
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`
	Reboot   string     `json:"reboot"`   // never, if-required, always
	Releases string     `json:"releases"` // none, patch
	// Active is the firewall that was active in a cluster when the run
	// started, made active again at the end; empty for one firewall.
	Active string            `json:"active,omitempty"`
	Hosts  []MaintenanceHost `json:"hosts"`
	// Host is the index of the host being worked on; len(Hosts) when the
	// hosts are done (switching back).
	Host  int                `json:"host"`
	Error string             `json:"error,omitempty"`
	Log   []MaintenanceEvent `json:"log"`
}

// MaintenanceHost is one firewall of a run and how far it got.
type MaintenanceHost struct {
	FirewallID uint   `json:"firewall_id"`
	Name       string `json:"name"`
	// Phase is the step it is at (web/maintenance.go's phases); Started
	// tells that the phase's job was started, so a resumed run waits for it
	// rather than start it again.
	Phase   string `json:"phase"`
	Started bool   `json:"started,omitempty"`
	// Release is the Portitor release it is updated to; empty for none.
	Release string `json:"release,omitempty"`
	// BootTime is the host's boot time when it was told to reboot: back
	// when it reports another.
	BootTime *time.Time `json:"boot_time,omitempty"`
	// Since is when the phase began, for its timeout.
	Since time.Time `json:"since"`
}

// MaintenanceEvent is a line of a run's log.
type MaintenanceEvent struct {
	Time    time.Time `json:"time"`
	Message string    `json:"message"`
}

// Deployment is one push to the agent.
type Deployment struct {
	Base
	FirewallID uint `json:"firewall_id"`
	// CommitID is the commit (Settings.LastCommit) that made it.
	CommitID int64 `json:"commit_id"`
	// Generation is the firewall's (Firewall.Generation).
	Generation int64  `json:"generation"`
	Username   string `json:"username"`
	// Status: applied, pending, confirmed, rolled_back, failed.
	Status  string `json:"status"`
	Message string `json:"message"`
	// Comment (what was done) and Reference (a ticket id) are the
	// committer's, given with the commit.
	Comment   string `json:"comment,omitempty"`
	Reference string `json:"reference,omitempty"`
	Document  string `json:"-"`
	// DocHash is docHash of the unredacted document; empty on rows older
	// than the column.
	DocHash string `json:"-"`
	Log     string `json:"log"`
	// Instances lists the instances built from the candidate; the others
	// kept what was deployed. Empty: all of them.
	Instances StringList `json:"instances"`
}

// AcmeProxyPolicy allows the ACME proxy's clients in Sources (any when
// empty; hosts/prefixes by name) names in Domains ("host.example.com", or
// "*.example.com" for any name below it), got upstream by Challenge:
// DNS-01, whose TXT records the DyndnsClient's provider writes, or
// HTTP-01, answered by the firewall on port 80 of the Interface. Policies
// are tried by name; a disabled one is left out.
type AcmeProxyPolicy struct {
	Base
	InstanceID     uint       `json:"instance_id"`
	Name           string     `json:"name"`
	Enabled        bool       `json:"enabled"`
	Description    string     `json:"description"`
	Domains        StringList `json:"domains"`
	Sources        StringList `json:"sources"`
	Challenge      string     `json:"challenge"`
	InterfaceID    *uint      `json:"interface_id"`
	DyndnsClientID *uint      `json:"dyndns_client_id"`
}

// SnmpUser is a read-only SNMPv3 user of an instance. Disabled, it is left
// out.
type SnmpUser struct {
	Base
	InstanceID   uint   `json:"instance_id"`
	Name         string `json:"name"`
	Enabled      bool   `json:"enabled"`
	Description  string `json:"description"`
	AuthProtocol string `json:"auth_protocol"`
	AuthPassword string `json:"-"`
	// PrivProtocol empty: authentication only (authNoPriv).
	PrivProtocol string `json:"priv_protocol"`
	PrivPassword string `json:"-"`
}

// SyslogServer is a remote syslog server rsyslog sends the host's journal
// to: the firewall's, deployed with its default instance. Disabled, it is
// left out.
type SyslogServer struct {
	Base
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	// Protocol, Format and Severity are fwconfig.SyslogProtocols',
	// SyslogFormats' and SyslogSeverities'.
	Protocol string `json:"protocol"`
	Format   string `json:"format"`
	Severity string `json:"severity"`
}

// Server is the server as the document holds it.
func (s *SyslogServer) Server() fwconfig.SyslogServer {
	return fwconfig.SyslogServer{Address: s.Address, Port: s.Port, Protocol: s.Protocol, Format: s.Format, Severity: s.Severity}
}

// User is the user as the document holds it.
func (u *SnmpUser) User() fwconfig.SNMPUser {
	return fwconfig.SNMPUser{
		Name: u.Name, AuthProtocol: u.AuthProtocol, AuthPassword: u.AuthPassword,
		PrivProtocol: u.PrivProtocol, PrivPassword: u.PrivPassword,
	}
}

// NICRename is a pending rename of physical NICs (web/nicrename.go,
// dev/design-nic-names.md): the configuration renamed, each host's .link
// file written, waiting for the hosts' reboot and the commit after it.
// While there is one the configuration is frozen.
type NICRename struct {
	Started time.Time       `json:"started"`
	User    string          `json:"user"`
	NICs    []NICRenameNIC  `json:"nics"`
	Hosts   []NICRenameHost `json:"hosts"`
	// Error is the last failed commit after the reboot.
	Error string `json:"error,omitempty"`
}

// NICRenameNIC is one interface renamed, and its NIC on each host.
type NICRenameNIC struct {
	// Interface is the configuration's name before; Name the new one.
	Interface string `json:"interface"`
	Name      string `json:"name"`
	// MACs are the NIC's MAC address by firewall name.
	MACs map[string]string `json:"macs"`
	// Before are, by firewall name, the NIC's name at boot before the
	// rename ("" for its kernel name): what a cancel gives it back.
	Before map[string]string `json:"before,omitempty"`
}

// NICRenameHost is a firewall of the rename and its boot time when the
// first .link file was written: rebooted once it reports a later one.
type NICRenameHost struct {
	FirewallID uint       `json:"firewall_id"`
	Name       string     `json:"name"`
	BootTime   *time.Time `json:"boot_time,omitempty"`
}
