// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package agentapi is the wire format of portitor-agent's management API,
// shared by the agent and its client in portitor-config.
package agentapi

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/abundo/portitor/internal/acme"
	"github.com/abundo/portitor/internal/dyndns"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

type ApplyRequest struct {
	Document fwconfig.Document `json:"document"`
	// ConfirmTimeoutSeconds > 0 rolls the change back unless confirmed.
	ConfirmTimeoutSeconds int `json:"confirm_timeout_seconds"`
}

type RenderRequest struct {
	Document fwconfig.Document `json:"document"`
}

type ConfirmRequest struct {
	Generation int64 `json:"generation"`
}

type LeasesResponse struct {
	Client []Lease                  `json:"client"`
	Server map[string][]ServerLease `json:"server"`
}

// RuleCountersResponse is the traffic of each rule with an ID
// (fwconfig.Rule.ID) since it was last applied.
type RuleCountersResponse struct {
	Rules map[uint32]RuleCounters `json:"rules"`
	// Drops is what each instance's filter chains dropped by themselves,
	// by instance name and then chain (input, forward, output), and
	// prerouting's reverse path check (RPF).
	Drops map[string]map[string]ChainDrops `json:"drops"`
	// NAT is what each NAT rule (by id) translated: the first packets of
	// the connections, as NAT sees no other.
	NAT map[uint32]NATCounter `json:"nat"`
}

// NATCounter is a NAT rule's counter.
type NATCounter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ChainDrops counts the packets a filter chain dropped outside the rules:
// Invalid those of no known connection (ct state invalid), Policy those no
// rule decided on (the chain's drop policy), IPOptions the IPv4 packets
// with options, nil when the chain doesn't drop them; RPF what the
// interfaces' reverse path check dropped, in prerouting alone, nil without
// one.
type ChainDrops struct {
	InvalidPackets   uint64  `json:"invalid_packets"`
	InvalidBytes     uint64  `json:"invalid_bytes"`
	PolicyPackets    uint64  `json:"policy_packets"`
	PolicyBytes      uint64  `json:"policy_bytes"`
	IPOptionsPackets *uint64 `json:"ip_options_packets,omitempty"`
	IPOptionsBytes   *uint64 `json:"ip_options_bytes,omitempty"`
	RPFPackets       *uint64 `json:"rpf_packets,omitempty"`
	RPFBytes         *uint64 `json:"rpf_bytes,omitempty"`
}

// RuleCounters counts a rule's traffic: Orig what the rule matched and the
// rest of the connections it accepted in the same direction, sent by the
// side that opened them; Reply the replies. Only accept rules have replies.
type RuleCounters struct {
	OrigPackets  uint64 `json:"orig_packets"`
	OrigBytes    uint64 `json:"orig_bytes"`
	ReplyPackets uint64 `json:"reply_packets"`
	ReplyBytes   uint64 `json:"reply_bytes"`
	// AppDropPackets are the packets a rule with applications dropped of
	// connections whose application it doesn't allow (render.CounterAppDrop).
	AppDropPackets uint64 `json:"app_drop_packets,omitempty"`
	AppDropBytes   uint64 `json:"app_drop_bytes,omitempty"`
}

// RateLimitsResponse is the traffic of each rate limit since it was last
// applied, by instance name and then rate limit name.
type RateLimitsResponse struct {
	Instances map[string]map[string]RateLimitStats `json:"instances"`
}

// RateLimitStats counts a rate limit's traffic. Orig and Reply are the
// rule counters (RuleCounters) of the rules that name it, added up: what
// went through it. Drop is what a policer dropped. Interfaces are a
// shaper's HTB classes, one per interface it queues on.
type RateLimitStats struct {
	OrigPackets  uint64        `json:"orig_packets"`
	OrigBytes    uint64        `json:"orig_bytes"`
	ReplyPackets uint64        `json:"reply_packets"`
	ReplyBytes   uint64        `json:"reply_bytes"`
	DropPackets  uint64        `json:"drop_packets"`
	DropBytes    uint64        `json:"drop_bytes"`
	Interfaces   []ShaperClass `json:"interfaces,omitempty"`
}

// Add adds o's counters to s (the two hosts of an HA pair), interface by
// interface.
func (s *RateLimitStats) Add(o RateLimitStats) {
	s.OrigPackets += o.OrigPackets
	s.OrigBytes += o.OrigBytes
	s.ReplyPackets += o.ReplyPackets
	s.ReplyBytes += o.ReplyBytes
	s.DropPackets += o.DropPackets
	s.DropBytes += o.DropBytes
	for _, c := range o.Interfaces {
		i := slices.IndexFunc(s.Interfaces, func(x ShaperClass) bool { return x.Interface == c.Interface })
		if i < 0 {
			s.Interfaces = append(s.Interfaces, c)
			continue
		}
		x := &s.Interfaces[i]
		x.Bytes += c.Bytes
		x.Packets += c.Packets
		x.Drops += c.Drops
		x.Overlimits += c.Overlimits
		x.Backlog += c.Backlog
		x.Qlen += c.Qlen
	}
}

// ShaperClass is a shaper's HTB class on one interface: what it sent,
// what it and its fq_codel queue dropped, how often it held packets back
// over the rate (Overlimits), and what is queued now (Backlog bytes, Qlen
// packets).
type ShaperClass struct {
	Interface  string `json:"interface"`
	Bytes      uint64 `json:"bytes"`
	Packets    uint64 `json:"packets"`
	Drops      uint64 `json:"drops"`
	Overlimits uint64 `json:"overlimits"`
	Backlog    uint64 `json:"backlog"`
	Qlen       uint64 `json:"qlen"`
}

type ErrorResponse struct {
	Error    string   `json:"error"`
	Problems []string `json:"problems,omitempty"`
}

type Status struct {
	Hostname   string           `json:"hostname"`
	Version    string           `json:"version"`
	DryRun     bool             `json:"dry_run"`
	Generation int64            `json:"generation"`
	LastApply  *time.Time       `json:"last_apply,omitempty"`
	LastError  string           `json:"last_error,omitempty"`
	Pending    *PendingStatus   `json:"pending,omitempty"`
	Instances  []InstanceStatus `json:"instances"`
	DHCPLeases []Lease          `json:"dhcp_client_leases"`
	DynDNS     []DynDNSStatus   `json:"dyndns"`
	// TunnelBroker is the endpoint updating of the 6in4 tunnels with a
	// tunnel broker account.
	TunnelBroker []TunnelBrokerStatus `json:"tunnel_broker"`
	// Certificates are the ACME certificates.
	Certificates []CertificateStatus `json:"certificates"`
	// ACMEProxy are the instances' ACME proxies.
	ACMEProxy []ACMEProxyStatus `json:"acme_proxy"`
	IPLists   []IPListStatus    `json:"ip_lists"`
	// DNSBlocklists are the instances' DNS blocklists.
	DNSBlocklists []DNSBlocklistStatus `json:"dns_blocklists"`
	// IDSRuleset is the IDS ruleset's download, when an instance has an
	// IDS.
	IDSRuleset *IDSRulesetStatus `json:"ids_ruleset,omitempty"`
	Tasks      []TaskStatus      `json:"tasks"`
	Programs   []ProgramStatus   `json:"programs"`
	// NICs are the physical interfaces on the firewall, wherever they are.
	NICs []NICStatus `json:"nics"`
	// AntiLockout is the input rule the agent adds in the default
	// instance for its API port; nil when disabled.
	AntiLockout *render.AntiLockout `json:"anti_lockout,omitempty"`
	// HA is the host's place in its HA pair and its quorum.
	HA *HAStatus `json:"ha,omitempty"`
	// Host is the firewall's memory, disks and CPU, for the dashboard.
	Host *HostStatus `json:"host,omitempty"`
}

// HostStatus is the firewall host's resources as /proc and statfs show
// them. The CPU times are counters since boot, so a usage is the
// difference between two of them.
type HostStatus struct {
	MemTotal     uint64 `json:"mem_total"`     // bytes
	MemAvailable uint64 `json:"mem_available"` // bytes
	SwapTotal    uint64 `json:"swap_total"`
	SwapFree     uint64 `json:"swap_free"`
	CPUs         int    `json:"cpus"`
	// CPUBusy and CPUTotal are the jiffies of all CPUs: busy is all but
	// idle and iowait.
	CPUBusy  uint64     `json:"cpu_busy"`
	CPUTotal uint64     `json:"cpu_total"`
	Load     [3]float64 `json:"load"` // 1, 5 and 15 minutes
	// Uptime is in seconds.
	Uptime int64        `json:"uptime"`
	Disks  []DiskStatus `json:"disks"`
}

// DiskStatus is one mounted filesystem's use.
type DiskStatus struct {
	Mount string `json:"mount"`
	Total uint64 `json:"total"` // bytes
	Free  uint64 `json:"free"`  // available to unprivileged users
	Used  uint64 `json:"used"`
}

// NICStatus is a physical interface: a real NIC (no link kind), or one the
// applied document declares physical (in a container it may be a veth).
type NICStatus struct {
	Name string `json:"name"`
	// Netns is empty for the root namespace.
	Netns string `json:"netns,omitempty"`
	MAC   string `json:"mac,omitempty"`
	// PermMAC is the NIC's own (hardware) address, which MAC differs from
	// when it is set (a cluster's shared address); what a NIC's name at
	// boot is matched by (dev/design-nic-names.md).
	PermMAC string `json:"perm_mac,omitempty"`
	// Vendor is PermMAC's vendor, when known.
	Vendor string `json:"vendor,omitempty"`
	State  string `json:"state"`
	// Up is the administrative state (IFF_UP), which the agent sets from
	// Interface.Enabled; State is the operational one.
	Up  bool `json:"up"`
	MTU int  `json:"mtu"`
	// Addresses are the static addresses (CIDR), link-local excluded.
	Addresses []string `json:"addresses"`
	// DHCPv4 and SLAAC: the interface has a dynamic address of that family.
	DHCPv4 bool `json:"dhcpv4,omitempty"`
	SLAAC  bool `json:"slaac,omitempty"`
}

// ProgramStatus is an external program the agent depends on.
type ProgramStatus struct {
	Name    string `json:"name"`
	Purpose string `json:"purpose"`
	// Path is empty when the program is not installed.
	Path string `json:"path,omitempty"`
	// Needed: the applied configuration uses it.
	Needed bool `json:"needed"`
}

type PendingStatus struct {
	Generation int64     `json:"generation"`
	Deadline   time.Time `json:"deadline"`
}

type InstanceStatus struct {
	Name       string            `json:"name"`
	Netns      string            `json:"netns,omitempty"`
	Interfaces []IfaceStatus     `json:"interfaces"`
	Routes     []RouteStatus     `json:"routes"`
	WireGuard  []WGStatus        `json:"wireguard"`
	Services   map[string]string `json:"services"`
	// IDS is the instance's IDS, when it has one and Suricata reads.
	IDS *IDSInstanceStatus `json:"ids,omitempty"`
}

// IDSInstanceStatus is an instance's Suricata: Lost counts the packet
// copies the kernel dropped because Suricata didn't read them in time
// (its NFLOG socket's drops), since Suricata started.
type IDSInstanceStatus struct {
	Lost uint64 `json:"lost"`
}

type IfaceStatus struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind,omitempty"`
	State     string   `json:"state"`
	MTU       int      `json:"mtu"`
	MAC       string   `json:"mac,omitempty"`
	Addresses []string `json:"addresses"`
	RxBytes   uint64   `json:"rx_bytes"`
	TxBytes   uint64   `json:"tx_bytes"`
	// Counters from ip -s: packets, errors and drops each way, received
	// multicast and overruns, sent carrier errors and collisions.
	RxPackets       uint64 `json:"rx_packets"`
	TxPackets       uint64 `json:"tx_packets"`
	RxErrors        uint64 `json:"rx_errors"`
	TxErrors        uint64 `json:"tx_errors"`
	RxDropped       uint64 `json:"rx_dropped"`
	TxDropped       uint64 `json:"tx_dropped"`
	RxOverErrors    uint64 `json:"rx_over_errors"`
	RxMulticast     uint64 `json:"rx_multicast"`
	TxCarrierErrors uint64 `json:"tx_carrier_errors"`
	TxCollisions    uint64 `json:"tx_collisions"`
}

type RouteStatus struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway,omitempty"`
	Dev      string `json:"dev,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Metric   int    `json:"metric,omitempty"`
}

type WGStatus struct {
	Interface  string         `json:"interface"`
	PublicKey  string         `json:"public_key"`
	ListenPort int            `json:"listen_port"`
	FwMark     string         `json:"fwmark,omitempty"` // "" when off
	Peers      []WGPeerStatus `json:"peers"`
}

type WGPeerStatus struct {
	PublicKey       string     `json:"public_key"`
	Endpoint        string     `json:"endpoint,omitempty"`
	AllowedIPs      []string   `json:"allowed_ips"`
	LatestHandshake *time.Time `json:"latest_handshake,omitempty"`
	RxBytes         uint64     `json:"rx_bytes"`
	TxBytes         uint64     `json:"tx_bytes"`
	Keepalive       int        `json:"keepalive,omitempty"` // seconds, 0 off
	PresharedKey    bool       `json:"preshared_key"`       // whether one is set (never the key)
}

// ServerLease is an active lease handed out by the DHCP server.
type ServerLease struct {
	Address  string    `json:"address"`
	MAC      string    `json:"mac"`
	Vendor   string    `json:"vendor,omitempty"` // the MAC address's, when known
	Hostname string    `json:"hostname,omitempty"`
	Expires  time.Time `json:"expires"`
}

// Lease is what the DHCP client (DHCPv4, or DHCPv6 with Family ipv6)
// learned on one interface.
type Lease struct {
	Instance  string `json:"instance"`
	Interface string `json:"interface"`
	Family    string `json:"family,omitempty"` // "" (ipv4) or ipv6
	Address   string `json:"address"`          // CIDR
	// Prefixes are the prefixes delegated to a DHCPv6 client (IA_PD).
	Prefixes    []string  `json:"prefixes,omitempty"`
	Router      string    `json:"router,omitempty"`
	DNS         []string  `json:"dns,omitempty"`
	Server      string    `json:"server,omitempty"`
	Obtained    time.Time `json:"obtained"`
	Expires     time.Time `json:"expires"`
	State       string    `json:"state"` // requesting, bound, error
	LastError   string    `json:"last_error,omitempty"`
	RenewAfter  time.Time `json:"renew_after"`
	RebindAfter time.Time `json:"rebind_after"`
	// More of what the server sent, for display: the agent uses none of it.
	Domain  string       `json:"domain,omitempty"`
	Search  []string     `json:"search,omitempty"`
	NTP     []string     `json:"ntp,omitempty"`
	MTU     int          `json:"mtu,omitempty"`
	Routes  []string     `json:"routes,omitempty"`  // classless static routes: "10.0.0.0/8 via 192.0.2.1"
	Options []DHCPOption `json:"options,omitempty"` // every option in the ACK
}

// DHCPOption is one option of a DHCP answer, decoded for display.
type DHCPOption struct {
	Code  int    `json:"code"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// DynDNSStatus is the state of a DNS update client.
type DynDNSStatus struct {
	Instance  string `json:"instance"`
	Name      string `json:"name"`
	Interface string `json:"interface"`
	dyndns.Status
}

// TunnelBrokerStatus is the state of a 6in4 tunnel's endpoint updating
// at the tunnel broker (Hurricane Electric).
type TunnelBrokerStatus struct {
	Instance  string `json:"instance"`
	Interface string `json:"interface"`
	// State: pending, ok, error, dry-run.
	State string `json:"state"`
	// Address is the IPv4 endpoint the broker last confirmed.
	Address    string     `json:"address,omitempty"`
	LastUpdate *time.Time `json:"last_update,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
}

// CertificateFiles is a stored certificate with its private key
// (GET /v1/certificates/{instance}/{name}), for portitor-config's own HTTPS.
type CertificateFiles struct {
	FullChain string `json:"fullchain"`
	PrivKey   string `json:"privkey"`
}

// CertificateStatus is the state of a certificate, got by ACME or
// imported.
type CertificateStatus struct {
	Instance string   `json:"instance"`
	Name     string   `json:"name"`
	Domains  []string `json:"domains"`
	// State: pending, issuing, ok, error, dry-run; expired for an
	// imported certificate past its end.
	State     string `json:"state"`
	LastError string `json:"last_error,omitempty"`
	// Dir holds the chain and key (fullchain.pem, privkey.pem).
	Dir string `json:"dir"`
	// The stored certificate, if any.
	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	Issuer    string     `json:"issuer,omitempty"`
	// Chain is the certification path from the top down, the certificate
	// last (fwconfig.ChainPath).
	Chain []string `json:"chain,omitempty"`
	// LastAttempt is the last order; NextAttempt the next check or retry.
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
}

// ACMEProxyStatus is the state of an instance's ACME proxy.
type ACMEProxyStatus struct {
	Instance string `json:"instance"`
	// Port is the HTTPS port; the ACME directory is
	// https://<address>:<port>/directory.
	Port int `json:"port"`
	// State: running, error, dry-run.
	State     string `json:"state"`
	LastError string `json:"last_error,omitempty"`
	// SelfSigned is the PEM certificate the server presents when no
	// certificate is chosen, for the clients to trust.
	SelfSigned string `json:"self_signed,omitempty"`
	// Issued are the latest certificates asked for, newest first.
	Issued []ACMEProxyIssue `json:"issued"`
}

// ACMEProxyIssue is a certificate the proxy got for a client, or failed
// to.
type ACMEProxyIssue struct {
	Time     time.Time  `json:"time"`
	Client   string     `json:"client"`
	Names    []string   `json:"names"`
	NotAfter *time.Time `json:"not_after,omitempty"`
	Issuer   string     `json:"issuer,omitempty"`
	Error    string     `json:"error,omitempty"`
}

// IPListStatus is the state of an IP list's download.
type IPListStatus struct {
	Name string `json:"name"`
	// State: pending (not downloaded yet), fetching, ok, error.
	State string `json:"state"`
	// Updated is the last successful download, whose counts follow.
	Updated *time.Time `json:"updated,omitempty"`
	IPv4    int        `json:"ipv4"`
	IPv6    int        `json:"ipv6"`
	// Skipped entries were not addresses, or not IP/range bans.
	Skipped     int        `json:"skipped"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

// DNSBlocklistStatus is the state of a DNS blocklist's downloads.
type DNSBlocklistStatus struct {
	Instance string `json:"instance"`
	Name     string `json:"name"`
	// State: pending (not downloaded yet), fetching, ok, error.
	State string `json:"state"`
	// Updated is the last successful download or check, Changed the
	// last that brought new content, whose counts follow.
	Updated *time.Time `json:"updated,omitempty"`
	Changed *time.Time `json:"changed,omitempty"`
	Names   int        `json:"names"`
	// Skipped entries were not names to block.
	Skipped     int        `json:"skipped"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	// Next is when it is downloaded again.
	Next *time.Time `json:"next,omitempty"`
}

// DNSBlocklistRequest names an instance's DNS blocklist
// (/v1/dns/blocklists/refresh).
type DNSBlocklistRequest struct {
	Instance string `json:"instance"`
	Name     string `json:"name"`
}

// CertificateRequest names an instance's ACME certificate
// (/v1/certificates/renew).
type CertificateRequest struct {
	Instance string `json:"instance"`
	Name     string `json:"name"`
}

// TaskStatus is the state of a scheduled task.
type TaskStatus struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Schedule string `json:"schedule"`
	// Next is when it runs next, in the firewall's time zone; nil when
	// the schedule never fires.
	Next    *time.Time `json:"next,omitempty"`
	Running bool       `json:"running"`
	// LastStart and LastEnd are of the last run; LastResult is ok or
	// error (LastError says why).
	LastStart  *time.Time `json:"last_start,omitempty"`
	LastEnd    *time.Time `json:"last_end,omitempty"`
	LastResult string     `json:"last_result,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
	// Output is the end of a command's output (stdout and stderr).
	Output string `json:"output,omitempty"`
}

// RunRequest names a task to run now (/v1/tasks/run) or an IP list to
// download now (/v1/iplists/refresh). Both answer 202 once started.
type RunRequest struct {
	Name string `json:"name"`
}

// ParseNftablesRequest is an nftables file to read (/v1/nftables/parse),
// for the import into a virtual firewall.
type ParseNftablesRequest struct {
	Text string `json:"text"`
}

// ParseNftablesResult is the file as nft read it: `nft -j list ruleset`
// (JSON) and `nft -a list ruleset` (Text, with rule handles), from a
// network namespace of its own.
type ParseNftablesResult struct {
	JSON json.RawMessage `json:"json"`
	Text string          `json:"text"`
}

// RenderResult is a preview: the files a document would produce next to
// the files currently applied.
type RenderResult struct {
	Files   []render.File `json:"files"`
	Current []render.File `json:"current"`
	// Rulesets is the path of each instance's nftables ruleset, in Files
	// and Current alike, by instance name.
	Rulesets map[string]string `json:"rulesets,omitempty"`
}

type ApplyResult struct {
	Generation     int64      `json:"generation"`
	Log            []string   `json:"log"`
	ConfirmBy      *time.Time `json:"confirm_by,omitempty"`
	RolledBack     bool       `json:"rolled_back,omitempty"`
	RollbackErrors string     `json:"rollback_error,omitempty"`
}

// LogEntry is one record of the agent's log. Ids increase across agent
// restarts (they start at the start time in microseconds).
type LogEntry struct {
	ID      int64             `json:"id"`
	Time    time.Time         `json:"time"`
	Level   string            `json:"level"`
	Message string            `json:"message"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

// LogsResponse holds the log entries after the id asked for.
type LogsResponse struct {
	Entries []LogEntry `json:"entries"`
}

// PacketLogEntry is a packet a ruleset logged: by a rule with Log set, or a
// built-in one the instance logs (a chain's invalid or policy drops, an
// auto input rule). Ids increase like LogEntry's.
type PacketLogEntry struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	Instance string    `json:"instance"`
	Chain    string    `json:"chain"`
	// Rule is the rule's number, as in the ruleset's comments, or 0 for a
	// built-in rule: Builtin is then policy, invalid or auto, and Service
	// the auto input rule's service.
	Rule         int    `json:"rule,omitempty"`
	Builtin      string `json:"builtin,omitempty"`
	Service      string `json:"service,omitempty"`
	Action       string `json:"action"`
	InInterface  string `json:"in_interface,omitempty"`
	OutInterface string `json:"out_interface,omitempty"`
	Family       string `json:"family"`   // ipv4, ipv6
	Protocol     string `json:"protocol"` // tcp, udp, icmp, ipv6-icmp, ... or the number
	Src          string `json:"src"`
	Dst          string `json:"dst"`
	SrcPort      uint16 `json:"src_port,omitempty"`
	DstPort      uint16 `json:"dst_port,omitempty"`
	// DstService is the destination port's name in the agent's
	// /etc/services ("https"), if it has one.
	DstService string `json:"dst_service,omitempty"`
	// Info is the TCP flags ("SYN") or the ICMP type and code ("type 8
	// code 0").
	Info   string `json:"info,omitempty"`
	Length int    `json:"length"` // of the IP packet
}

// PacketLogResponse holds the packet log entries after the id asked for.
type PacketLogResponse struct {
	Entries []PacketLogEntry `json:"entries"`
}

// DNSQueryEntry is a query an instance's DNS server answered, logged
// when the instance has query logging on and the query passed its
// filters. Ids increase like LogEntry's.
type DNSQueryEntry struct {
	ID         int64     `json:"id"`
	Time       time.Time `json:"time"`
	Instance   string    `json:"instance"`
	Client     string    `json:"client"`
	ClientPort uint16    `json:"client_port,omitempty"`
	Name       string    `json:"name"`
	Class      string    `json:"class"` // IN
	Type       string    `json:"type"`  // A, AAAA, ...
	// Flags are BIND's: + recursion desired, S signed, E(n) EDNS version,
	// T TCP, D DO, C CD, V valid cookie, K cookie.
	Flags  string `json:"flags,omitempty"`
	Server string `json:"server,omitempty"` // the address asked
}

// IDSRulesetStatus is the IDS ruleset's download (fwconfig.IDSRuleset).
type IDSRulesetStatus struct {
	URL string `json:"url"`
	// State: pending (not downloaded yet), fetching, ok, error.
	State string `json:"state"`
	// Updated is the last successful download or check, Changed the
	// last that brought a new ruleset, whose counts follow.
	Updated     *time.Time `json:"updated,omitempty"`
	Changed     *time.Time `json:"changed,omitempty"`
	Rules       int        `json:"rules"`
	Files       int        `json:"files"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

// IDSAlert is an alert of an instance's IDS (Suricata's EVE alert).
type IDSAlert struct {
	ID       int64     `json:"id"`
	Time     time.Time `json:"time"`
	Instance string    `json:"instance"`
	Src      string    `json:"src"`
	SrcPort  uint16    `json:"src_port,omitempty"`
	Dst      string    `json:"dst"`
	DstPort  uint16    `json:"dst_port,omitempty"`
	Proto    string    `json:"proto"`
	AppProto string    `json:"app_proto,omitempty"`
	// SignatureID and Rev identify the rule; Signature is its message.
	SignatureID uint64 `json:"signature_id"`
	Rev         int    `json:"rev,omitempty"`
	Signature   string `json:"signature"`
	Category    string `json:"category,omitempty"`
	// Severity: 1 high, 2 medium, 3 low (the rule's classtype priority).
	Severity int    `json:"severity"`
	FlowID   uint64 `json:"flow_id,omitempty"`
}

// IDSAlertsResponse holds the IDS alerts after the id asked for.
type IDSAlertsResponse struct {
	Entries []IDSAlert `json:"entries"`
}

// DNSQueryLogResponse holds the logged DNS queries after the id asked for.
type DNSQueryLogResponse struct {
	Entries []DNSQueryEntry `json:"entries"`
}

// ConsoleResize is the one text message on the console WebSocket
// (/v1/console, and /api/agent/console in portitor-config, which passes
// messages through). Binary messages are terminal data both ways.
type ConsoleResize struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// SystemStatus is the firewall's operating system, the package upgrades apt
// offers, the Portitor releases from the last check, and the update jobs
// (GET /v1/system).
type SystemStatus struct {
	Hostname       string     `json:"hostname"`
	OS             string     `json:"os"`
	Kernel         string     `json:"kernel"`
	BootTime       *time.Time `json:"boot_time,omitempty"`
	RebootRequired bool       `json:"reboot_required"`
	// Packages are the upgrades in apt's package lists (as of the last
	// `apt-get update`, which a check runs).
	Packages []PackageUpgrade `json:"packages"`
	// Releases is `install.py --list --json` from the last check; nil
	// before one, or when it failed (ReleasesError).
	Releases      *Releases `json:"releases,omitempty"`
	ReleasesError string    `json:"releases_error,omitempty"`
	// Installer tells whether /usr/lib/portitor/install.py is there.
	Installer bool        `json:"installer"`
	Jobs      []SystemJob `json:"jobs"`
}

type PackageUpgrade struct {
	Name     string `json:"name"`
	From     string `json:"from"`
	To       string `json:"to"`
	Security bool   `json:"security"`
}

// Releases is install.py's `--list --json` output.
type Releases struct {
	// Installed maps "web" and "agent" to the version installed on the
	// firewall host (only the parts that are installed there).
	Installed map[string]string `json:"installed"`
	Latest    string            `json:"latest"`
	Releases  []Release         `json:"releases"`
}

type Release struct {
	Tag         string `json:"tag"`
	Date        string `json:"date"`
	Prerelease  bool   `json:"prerelease"`
	Notes       string `json:"notes"`
	Newer       bool   `json:"newer"`
	Installable bool   `json:"installable"`
	// Broken is why the release must not be installed (a "Broken:" line in
	// its release notes), or empty.
	Broken string `json:"broken,omitempty"`
}

// Update jobs.
const (
	// JobCheck runs apt-get update and lists the Portitor releases.
	JobCheck = "check"
	// JobUpgrade upgrades the Debian packages.
	JobUpgrade = "upgrade"
	// JobUpdate installs a Portitor release (SystemJobRequest.Release).
	JobUpdate = "update"
)

// Job states.
const (
	JobRunning   = "running"
	JobSucceeded = "succeeded"
	JobFailed    = "failed"
)

// SystemJob is the latest run of an update job.
type SystemJob struct {
	Name     string     `json:"name"`
	State    string     `json:"state"`
	Started  *time.Time `json:"started,omitempty"`
	Finished *time.Time `json:"finished,omitempty"`
	// Output is the end of what the job printed.
	Output string `json:"output"`
}

// SystemJobRequest starts an update job (POST /v1/system/jobs).
type SystemJobRequest struct {
	Job     string `json:"job"`
	Release string `json:"release,omitempty"`
}

// CaptureRequest starts a packet capture (POST /v1/capture). The answer is
// the capture as a pcap stream (tcpdump -w -), sent no faster than
// RateKbps, until MaxPackets or MaxSeconds is reached or the client
// disconnects. An error before the first packet is a JSON ErrorResponse.
type CaptureRequest struct {
	Instance  string `json:"instance"`
	Interface string `json:"interface"` // an interface of the instance, or "any"
	// Filter is a pcap-filter(7) expression; empty captures everything.
	Filter     string `json:"filter,omitempty"`
	Snaplen    int    `json:"snaplen,omitempty"`     // bytes per packet; 0 is CaptureMaxSnaplen
	MaxPackets int    `json:"max_packets,omitempty"` // 0 is CaptureMaxPackets
	MaxSeconds int    `json:"max_seconds,omitempty"` // 0 is CaptureMaxSeconds
	// RateKbps caps the stream to portitor-config (kbit/s); 0 is unlimited.
	RateKbps int `json:"rate_kbps,omitempty"`
}

// Capture limits, enforced by the agent.
const (
	CaptureMaxSnaplen   = 65535
	CaptureMaxPackets   = 1_000_000
	CaptureMaxSeconds   = 3600
	CaptureMaxFilterLen = 1024
	// CaptureMaxSessions is how many captures may run at once.
	CaptureMaxSessions = 2
	// CaptureDefaultRateKbps is portitor-config's default stream rate.
	CaptureDefaultRateKbps = 1000
)

// NeighboursResponse is what the instances' interfaces see of their
// neighbours: the kernel's ARP and ND tables and the LLDP neighbours heard.
type NeighboursResponse struct {
	IP   []IPNeighbour   `json:"ip"`
	LLDP []LLDPNeighbour `json:"lldp"`
	// LLDPPorts are the interfaces the agent runs LLDP on.
	LLDPPorts []LLDPPort `json:"lldp_ports"`
}

// RoutingTableResponse is the instances' IPv4 and IPv6 routing tables
// (all tables, from `ip route show table all`).
type RoutingTableResponse struct {
	Routes []RouteEntry `json:"routes"`
}

// RouteEntry is a route of one of an instance's routing tables.
type RouteEntry struct {
	Instance    string `json:"instance"`
	Family      string `json:"family"` // ipv4 or ipv6
	Table       string `json:"table"`  // main, local, or a name or number
	Type        string `json:"type"`   // unicast, unreachable, blackhole, ...
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	// PeerInstance is the other instance whose interface has the gateway's
	// address (a route learned from another VF over a link).
	PeerInstance string `json:"peer_instance,omitempty"`
	Interface    string `json:"interface,omitempty"`
	// Protocol is who added it: kernel, static, dhcp, ra, bgp, ospf, 99
	// (the agent), ...
	Protocol string `json:"protocol,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Source   string `json:"source,omitempty"`
	Metric   int    `json:"metric,omitempty"`
}

// IPNeighbour is an entry of an ARP (IPv4) or ND (IPv6) table, from
// `ip neigh`.
type IPNeighbour struct {
	Instance  string `json:"instance"`
	Interface string `json:"interface"`
	// VRF is the interface's VRF, "" for none.
	VRF     string `json:"vrf,omitempty"`
	Family  string `json:"family"` // ipv4 (ARP) or ipv6 (ND)
	Address string `json:"address"`
	MAC     string `json:"mac,omitempty"`
	// Vendor is the MAC address's vendor, when known.
	Vendor string `json:"vendor,omitempty"`
	// State is the kernel's NUD state in lower case (reachable, stale,
	// delay, probe, failed, incomplete, permanent, noarp).
	State string `json:"state"`
	// Router: an IPv6 neighbour that announced itself as a router.
	Router bool `json:"router,omitempty"`
}

// LLDPPort is an interface LLDP runs on; Error is why it can't, now.
type LLDPPort struct {
	Instance  string `json:"instance"`
	Interface string `json:"interface"`
	Error     string `json:"error,omitempty"`
}

// LLDPNeighbour is what a neighbour's last LLDP frame on an interface said
// (IEEE 802.1AB).
type LLDPNeighbour struct {
	Instance  string `json:"instance"`
	Interface string `json:"interface"`
	// SourceMAC is the frame's source address.
	SourceMAC string `json:"source_mac"`
	// Vendor is SourceMAC's vendor, when known.
	Vendor string `json:"vendor,omitempty"`
	// ChassisID and PortID as text, with their subtype's name (mac,
	// interface name, local, ...).
	ChassisID         string `json:"chassis_id"`
	ChassisIDSubtype  string `json:"chassis_id_subtype"`
	PortID            string `json:"port_id"`
	PortIDSubtype     string `json:"port_id_subtype"`
	TTL               int    `json:"ttl"` // seconds, as sent
	PortDescription   string `json:"port_description,omitempty"`
	SystemName        string `json:"system_name,omitempty"`
	SystemDescription string `json:"system_description,omitempty"`
	// Capabilities the system has and the ones enabled: bridge, router,
	// station, ...
	Capabilities        []string `json:"capabilities,omitempty"`
	EnabledCapabilities []string `json:"enabled_capabilities,omitempty"`
	ManagementAddresses []string `json:"management_addresses,omitempty"`
	// PortVLAN is the port's VLAN id (IEEE 802.1 port VLAN id TLV); 0 when
	// not sent.
	PortVLAN  int       `json:"port_vlan,omitempty"`
	VLANNames []string  `json:"vlan_names,omitempty"` // "10 office"
	MaxFrame  int       `json:"max_frame,omitempty"`  // IEEE 802.3 maximum frame size
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Expires   time.Time `json:"expires"`
}

// TraceRequest starts an MTR-style traceroute (POST /v1/trace): mtr runs
// in the instance's namespace and the answer is a stream of TraceEvents,
// one JSON object per line, until Count rounds are sent or the client
// disconnects. An error before mtr starts is a JSON ErrorResponse.
type TraceRequest struct {
	Instance string `json:"instance"`
	// Interface is the instance interface to send from; empty lets the
	// routing table decide.
	Interface string `json:"interface,omitempty"`
	// Target is an IPv4 or IPv6 address, or a DNS name that the agent
	// resolves in the instance's namespace (of Family, if given).
	Target string `json:"target"`
	Family string `json:"family,omitempty"` // "", "ipv4" or "ipv6"
	Count  int    `json:"count,omitempty"`  // rounds; 0 is TraceDefaultCount
	// Protocol is what the probes are: "" or "icmp" (echo requests), or
	// "udp" (datagrams to high ports).
	Protocol string `json:"protocol,omitempty"`
}

// TraceEvent is the address traced ("target", first), a hop address's
// reverse DNS name ("name", when one is found), or one line of
// mtr --raw: a probe sent to hop Hop ("sent"),
// the address that answers for a hop ("host"), or a reply ("reply") with
// its round trip in microseconds. "error" ends a trace that failed.
type TraceEvent struct {
	Type  string `json:"type"`
	Hop   int    `json:"hop"`
	Seq   int    `json:"seq,omitempty"`
	Addr  string `json:"addr,omitempty"`
	RTTus int    `json:"rtt_us,omitempty"`
	Name  string `json:"name,omitempty"`
	Error string `json:"error,omitempty"`
}

// Traceroute limits, enforced by the agent.
const (
	TraceDefaultCount = 10
	TraceMaxCount     = 3600
	// TraceMaxSessions is how many traces may run at once.
	TraceMaxSessions = 4
)

// ProbeRequest starts a connectivity test (POST /v1/probe) from the
// instance's namespace: every Interval milliseconds, Count times (0: until
// the client disconnects, at most ProbeMaxTime), an ICMP echo, a TCP
// connect to Port, a UDP datagram to Port that waits for an answer, an ARP
// request on Interface (IPv4, on the link), a DNS query to the server Target
// on Port, or an HTTP or HTTPS GET of Path from Target on Port. The
// answer is a stream of ProbeEvents, one JSON object per line. An error
// before the first probe is a JSON ErrorResponse.
type ProbeRequest struct {
	Instance string `json:"instance"`
	// Interface is the instance interface to send from (SO_BINDTODEVICE);
	// empty lets the routing table decide.
	Interface string `json:"interface,omitempty"`
	// Target is an IPv4 or IPv6 address, or a DNS name that the agent
	// resolves in the instance's namespace (of Family, if given).
	Target   string `json:"target"`
	Family   string `json:"family,omitempty"`   // "", "ipv4" or "ipv6"
	Protocol string `json:"protocol"`           // "icmp", "tcp", "udp", "arp", "dns", "http" or "https"
	Port     int    `json:"port,omitempty"`     // tcp, udp, dns, http and https
	Count    int    `json:"count,omitempty"`    // probes; 0 until stopped
	Interval int    `json:"interval,omitempty"` // ms; 0 is ProbeDefaultInterval
	Timeout  int    `json:"timeout,omitempty"`  // ms; 0 is ProbeDefaultTimeout
	// Size is an ICMP echo's data bytes (0: ProbeDefaultSize).
	Size int `json:"size,omitempty"`
	// Payload is what a UDP probe sends (may be empty).
	Payload string `json:"payload,omitempty"`
	// Name is what a DNS probe asks for (Query is its record type, "A" by
	// default) and, for an HTTP or HTTPS probe, the host name for the Host
	// header and SNI (the portal fills it in with the typed destination; the
	// connection goes to Target).
	Name  string `json:"name,omitempty"`
	Query string `json:"query,omitempty"`
	// Expect is an answer a DNS probe must get (any record of the answer
	// equal to it); empty counts any answer without an error code.
	Expect string `json:"expect,omitempty"`
	// Path is an HTTP or HTTPS probe's request path ("/" by default).
	Path string `json:"path,omitempty"`
}

// ProbeEvent is the address probed ("target", first, with the protocol and
// port), one probe's result ("probe"), or "error", which ends a test that
// failed. A probe's Status is "ok" (an echo reply, a TCP connection or a UDP
// answer; RTTus is its round trip), "refused" (a TCP reset or an ICMP port
// unreachable: the host answers, the port is closed; RTTus too),
// "unreachable" (an ICMP error from From, with Error saying which), "timeout"
// or "error" (the probe could not be sent, or a DNS answer was an error or
// not the expected one). Info is what an ok probe learned: the MAC address
// that answered an ARP request, a DNS answer, an HTTP status line. Probes are numbered from 1 (Seq)
// and At is when one was sent (Unix milliseconds); results may come out of
// order when the timeout is longer than the interval.
type ProbeEvent struct {
	Type     string `json:"type"`
	Addr     string `json:"addr,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Port     int    `json:"port,omitempty"`
	Seq      int    `json:"seq,omitempty"`
	At       int64  `json:"at,omitempty"`
	Status   string `json:"status,omitempty"`
	RTTus    int64  `json:"rtt_us,omitempty"`
	From     string `json:"from,omitempty"`
	Error    string `json:"error,omitempty"`
	Info     string `json:"info,omitempty"`
}

// Connectivity test limits, enforced by the agent.
const (
	ProbeDefaultInterval = 1000
	ProbeMinInterval     = 100
	ProbeMaxInterval     = 60000
	ProbeDefaultTimeout  = 2000
	ProbeMaxTimeout      = 10000
	ProbeDefaultSize     = 56
	ProbeMaxSize         = 9000
	ProbeMaxPayload      = 1400
	ProbeMaxExpect       = 255
	ProbeMaxPath         = 1024
	ProbeMaxCount        = 100000
	// ProbeMaxTime ends any test, counted or not.
	ProbeMaxTime = 24 * time.Hour
	// ProbeMaxSessions is how many tests may run at once.
	ProbeMaxSessions = 8
)

// IperfRequest starts an iperf3 test (POST /v1/iperf) in the instance's
// namespace: a client to Target, or a server on Port that the instance's
// ruleset opens while it runs (render.IperfServerSet). The answer is a
// stream of IperfEvents, one JSON object per line, until the test (or
// the server's Duration) ends or the client disconnects. An error before
// iperf3 starts is a JSON ErrorResponse.
type IperfRequest struct {
	Instance string `json:"instance"`
	Mode     string `json:"mode"` // "client" or "server"
	// Interface binds the test to an instance interface (--bind-dev);
	// empty lets the routing table decide (and a server listens on all).
	Interface string `json:"interface,omitempty"`
	// Target is the client's server: an IPv4 or IPv6 address, or a DNS
	// name that the agent resolves in the instance's namespace (of
	// Family, if given).
	Target string `json:"target,omitempty"`
	Family string `json:"family,omitempty"` // "", "ipv4" or "ipv6"
	Port   int    `json:"port,omitempty"`   // 0 is IperfDefaultPort
	// Duration is the client's test time, or how long the server
	// listens, in seconds; 0 is the mode's default.
	Duration int `json:"duration,omitempty"`
	// The client's test: "tcp" (default) or "udp", the parallel streams,
	// "send" (default), "receive" (-R) or "both" (--bidir), and the
	// target bitrate in bits/s (0: unlimited for TCP, iperf3's 1 Mbit/s
	// for UDP).
	Protocol  string `json:"protocol,omitempty"`
	Streams   int    `json:"streams,omitempty"`
	Direction string `json:"direction,omitempty"`
	Bitrate   int64  `json:"bitrate,omitempty"`
	// OneOff ends the server after one test (-1).
	OneOff bool `json:"one_off,omitempty"`
}

// IperfEvent is one event of a test: the server "listening" on Port, a
// test's "start" (Remote, the peer's address; Protocol, Duration and
// Streams as the client asked), an "interval" with its Sums (one a
// second, one per direction), its "end" with the totals, or "error"
// (a failed test; a server goes on listening unless it is one-off).
type IperfEvent struct {
	Type     string     `json:"type"`
	Port     int        `json:"port,omitempty"`
	Remote   string     `json:"remote,omitempty"`
	Protocol string     `json:"protocol,omitempty"`
	Duration int        `json:"duration,omitempty"`
	Streams  int        `json:"streams,omitempty"`
	Sums     []IperfSum `json:"sums,omitempty"`
	Error    string     `json:"error,omitempty"`
}

// IperfSum is the traffic of one direction over an interval or a whole
// test, seen from the firewall: Dir "sent" or "received". In an "end"
// event a direction has its sender's and its receiver's sum (Receiver).
type IperfSum struct {
	Dir           string  `json:"dir"`
	Receiver      bool    `json:"receiver,omitempty"`
	Start         float64 `json:"start"`
	End           float64 `json:"end"`
	Bytes         int64   `json:"bytes"`
	BitsPerSecond float64 `json:"bits_per_second"`
	// TCP: the sender's retransmits; UDP: the receiver's jitter and loss.
	Retransmits *int64   `json:"retransmits,omitempty"`
	JitterMs    *float64 `json:"jitter_ms,omitempty"`
	LostPackets *int64   `json:"lost_packets,omitempty"`
	Packets     *int64   `json:"packets,omitempty"`
	LostPercent *float64 `json:"lost_percent,omitempty"`
}

// iperf3 limits, enforced by the agent.
const (
	IperfDefaultPort           = 5201
	IperfDefaultDuration       = 10
	IperfMaxDuration           = 3600
	IperfDefaultServerDuration = 600
	IperfMaxStreams            = 128
	// IperfMaxSessions is how many tests and servers may run at once.
	IperfMaxSessions = 2
)

// ServiceLogRequest follows a service's journal (POST /v1/servicelog):
// the answer is journalctl's text, a line per entry, starting with the
// last ServiceLogLines entries, until the client disconnects. Unit must be
// one of the instance's services in its status. An error before
// journalctl starts is a JSON ErrorResponse.
type ServiceLogRequest struct {
	Instance string `json:"instance"`
	Unit     string `json:"unit"`
}

const (
	// ServiceLogLines is how many earlier entries a service log starts with.
	ServiceLogLines = 200
	// ServiceLogMaxSessions is how many service logs may be followed at once.
	ServiceLogMaxSessions = 8
)

// JournalRequest follows the host's whole journal (POST /v1/journal), as
// ServiceLogRequest follows one service's: journalctl's text, starting with
// the last JournalLines entries, until the client disconnects. It shares
// ServiceLogMaxSessions with the service logs.
type JournalRequest struct {
	// Lines is how many earlier entries it starts with: JournalLines when
	// 0, at most JournalMaxLines.
	Lines int `json:"lines,omitempty"`
}

const (
	JournalLines    = 500
	JournalMaxLines = 10000
)

// SyslogStatus is the host's syslog (GET /v1/syslog): rsyslog, which sends
// the journal to the default instance's syslog servers (none when it has
// none), and the journal it reads.
type SyslogStatus struct {
	Servers []fwconfig.SyslogServer `json:"servers"`
	// Unit is rsyslog's, State its ActiveState ("active", "inactive",
	// "failed"...), Since when it entered it.
	Unit  string     `json:"unit"`
	State string     `json:"state"`
	Since *time.Time `json:"since,omitempty"`
	// JournalBytes is the journal files' size; JournalPersistent tells
	// whether the journal is kept on disk (/var/log/journal), over
	// reboots, or only in /run.
	JournalBytes      int64 `json:"journal_bytes"`
	JournalPersistent bool  `json:"journal_persistent"`
	// JournalSince is the oldest entry's time.
	JournalSince *time.Time `json:"journal_since,omitempty"`
}

// ConnectionsRequest streams an instance's connection tracking table
// (POST /v1/connections): the answer is a ConnectionsSnapshot per line,
// one every IntervalMs at most, until the client disconnects. An error
// before the first is a JSON ErrorResponse.
type ConnectionsRequest struct {
	Instance   string `json:"instance"`
	IntervalMs int    `json:"interval_ms,omitempty"` // 0 is ConnectionsDefaultIntervalMs
	Max        int    `json:"max,omitempty"`         // entries per snapshot; 0 is ConnectionsDefaultMax
	// VRF limits the connections to those of a VRF (Connection.VRF), ""
	// to those of none; nil: all.
	VRF *string `json:"vrf,omitempty"`
}

// ConnectionsFlushRequest empties an instance's connection tracking table
// (POST /v1/connections/flush, 200 when done): every tracked connection is
// forgotten, so established ones are cut unless their next packet starts a
// new, allowed connection.
type ConnectionsFlushRequest struct {
	Instance string `json:"instance"`
}

// DHCPRenewRequest asks the DHCP client of an instance's interface to
// renew its lease now (POST /v1/dhcp/renew, 200 when asked; 404 when the
// interface runs no such client): Family "" is DHCPv4, "ipv6" DHCPv6.
type DHCPRenewRequest struct {
	Instance  string `json:"instance"`
	Interface string `json:"interface"`
	Family    string `json:"family,omitempty"`
}

// ConnectionsSnapshot is the table at one moment: Total entries, of
// which the first Max (by bytes, largest first) are in Entries. A
// snapshot that failed has only Error.
type ConnectionsSnapshot struct {
	Time    time.Time    `json:"time"`
	Total   int          `json:"total"`
	Entries []Connection `json:"entries"`
	Error   string       `json:"error,omitempty"`
}

// Connection is one conntrack entry: the original direction (Src, Dst)
// and the reply's addresses (ReplySrc, ReplyDst), which differ from them
// under NAT. Mark is the id of the rule that accepted it (render.RuleCounter's
// ct mark), 0 for none.
type Connection struct {
	// VRF is the VRF the connection came in on or left by, from the
	// firewall (its conntrack label, render.writeVRFLabels); "" for none.
	VRF          string `json:"vrf,omitempty"`
	Family       string `json:"family"` // "ipv4" or "ipv6"
	Protocol     string `json:"protocol"`
	Src          string `json:"src"`
	Dst          string `json:"dst"`
	SrcPort      uint16 `json:"sport,omitempty"`
	DstPort      uint16 `json:"dport,omitempty"`
	ReplySrc     string `json:"reply_src"`
	ReplyDst     string `json:"reply_dst"`
	ReplySrcPort uint16 `json:"reply_sport,omitempty"`
	ReplyDstPort uint16 `json:"reply_dport,omitempty"`
	State        string `json:"state,omitempty"` // TCP state
	Packets      uint64 `json:"packets"`
	Bytes        uint64 `json:"bytes"`
	ReplyPackets uint64 `json:"reply_packets"`
	ReplyBytes   uint64 `json:"reply_bytes"`
	// Mark is the id of the rule that accepted the connection (ct mark's
	// low 24 bits).
	Mark uint32 `json:"mark,omitempty"`
	// Application is its application protocol, when a rule with
	// applications had it identified; AppPending while it waits for it.
	Application string `json:"application,omitempty"`
	AppPending  bool   `json:"app_pending,omitempty"`
	Timeout     uint32 `json:"timeout"`         // seconds left
	Start       int64  `json:"start,omitempty"` // Unix seconds, when the kernel keeps timestamps
}

// Connection table limits, enforced by the agent.
const (
	ConnectionsDefaultIntervalMs = 2000
	ConnectionsMinIntervalMs     = 1000
	ConnectionsDefaultMax        = 1000
	ConnectionsMaxEntries        = 5000
	// ConnectionsMaxSessions is how many streams may run at once.
	ConnectionsMaxSessions = 4
)

// BGPResponse is the BGP state of the instances that run it, from FRR.
type BGPResponse struct {
	Instances []BGPInstance `json:"instances"`
}

// BGPInstance is one instance's BGP state. Error says why FRR could not
// be asked (not running yet, say).
type BGPInstance struct {
	Instance string `json:"instance"`
	// VRF is the VRF whose BGP this is, "" for the main table's.
	VRF      string        `json:"vrf,omitempty"`
	RouterID string        `json:"router_id,omitempty"`
	ASN      uint32        `json:"asn,omitempty"`
	Error    string        `json:"error,omitempty"`
	Peers    []BGPPeerInfo `json:"peers"`
	// Routes are the best and other paths of the BGP table, at most
	// BGPMaxRoutes per address family.
	Routes          []BGPRoute `json:"routes"`
	RoutesTruncated bool       `json:"routes_truncated,omitempty"`
}

// BGPMaxRoutes caps the routes per address family in a BGPInstance.
const BGPMaxRoutes = 2000

// BGPPeerInfo is a neighbour's session.
type BGPPeerInfo struct {
	Address     string `json:"address"`
	RemoteAS    uint32 `json:"remote_as"`
	LocalAS     uint32 `json:"local_as,omitempty"`
	Description string `json:"description,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	// State is the BGP state (Idle, Connect, Active, OpenSent,
	// OpenConfirm, Established), or Idle (Admin) when shut down.
	State string `json:"state"`
	// Uptime is the time in the state, as FRR writes it (01:02:03, 1d02h).
	Uptime     string `json:"uptime,omitempty"`
	UptimeSecs int64  `json:"uptime_secs,omitempty"`
	MsgRcvd    int64  `json:"msg_rcvd"`
	MsgSent    int64  `json:"msg_sent"`
	// Families are the address families' prefix counts, by "ipv4" and
	// "ipv6".
	Families  map[string]BGPPeerFamily `json:"families"`
	LastReset string                   `json:"last_reset,omitempty"`
}

type BGPPeerFamily struct {
	PrefixesReceived int64 `json:"prefixes_received"`
	PrefixesSent     int64 `json:"prefixes_sent"`
}

// BGPRoute is a path of the BGP table.
type BGPRoute struct {
	Family    string `json:"family"`
	Prefix    string `json:"prefix"`
	NextHop   string `json:"next_hop,omitempty"`
	Best      bool   `json:"best,omitempty"`
	Valid     bool   `json:"valid,omitempty"`
	Metric    *int64 `json:"metric,omitempty"`
	LocalPref *int64 `json:"local_pref,omitempty"`
	Weight    int64  `json:"weight,omitempty"`
	Path      string `json:"path,omitempty"`
	Origin    string `json:"origin,omitempty"`
	PeerID    string `json:"peer,omitempty"`
}

// BGPNeighborRoutes are the prefixes of one BGP neighbour, in IPv4 and
// IPv6 unicast: received (before the inbound policy), filtered (received
// and denied by it) and advertised (after the outbound policy). Received
// and Filtered need soft reconfiguration inbound; without it, Received
// holds the accepted routes (ReceivedAccepted) and Filtered is empty. Notes
// say what FRR could not show (a family left out as too large, say).
type BGPNeighborRoutes struct {
	Received         []BGPRoute `json:"received"`
	ReceivedAccepted bool       `json:"received_accepted,omitempty"`
	Filtered         []BGPRoute `json:"filtered"`
	Advertised       []BGPRoute `json:"advertised"`
	Notes            []string   `json:"notes,omitempty"`
}

// BGPNeighborDetail is FRR's JSON of one BGP neighbour (`show bgp
// neighbors <n> json`), passed on as it is.
type BGPNeighborDetail struct {
	Neighbor string          `json:"neighbor"`
	Detail   json.RawMessage `json:"detail"`
}

// BGPMaxNeighborRoutes caps each list of BGPNeighborRoutes per address
// family.
const BGPMaxNeighborRoutes = 50000

// OSPFResponse is the OSPF state of the instances that run it, from FRR.
type OSPFResponse struct {
	Instances []OSPFInstance `json:"instances"`
}

// OSPFInstance is one instance's OSPFv2 and OSPFv3 state; nil for a
// version it does not run.
type OSPFInstance struct {
	Instance string `json:"instance"`
	// VRF is the VRF whose OSPF this is, "" for the main table's.
	VRF string     `json:"vrf,omitempty"`
	V2  *OSPFState `json:"v2,omitempty"`
	V3  *OSPFState `json:"v3,omitempty"`
}

// OSPFState is one OSPF version's state. Error says why FRR could not be
// asked (not running yet, say).
type OSPFState struct {
	RouterID   string              `json:"router_id,omitempty"`
	Error      string              `json:"error,omitempty"`
	Areas      []OSPFAreaInfo      `json:"areas"`
	Interfaces []OSPFInterfaceInfo `json:"interfaces"`
	Neighbors  []OSPFNeighborInfo  `json:"neighbors"`
	// Routes are OSPF's routing table, at most OSPFMaxRoutes.
	Routes          []OSPFRoute `json:"routes"`
	RoutesTruncated bool        `json:"routes_truncated,omitempty"`
}

// OSPFMaxRoutes caps the routes in an OSPFState.
const OSPFMaxRoutes = 2000

// OSPFAreaInfo is an area the router is in.
type OSPFAreaInfo struct {
	ID         string `json:"id"`
	Type       string `json:"type,omitempty"` // stub, nssa; empty when normal
	Interfaces int    `json:"interfaces"`
	// FullAdjacencies are the neighbours in state Full.
	FullAdjacencies int `json:"full_adjacencies"`
	LSAs            int `json:"lsas"`
}

// OSPFInterfaceInfo is an interface OSPF runs on.
type OSPFInterfaceInfo struct {
	Name    string `json:"name"`
	Area    string `json:"area,omitempty"`
	Address string `json:"address,omitempty"`
	// State is the interface state: DR, Backup, DROther, Point-To-Point,
	// Loopback, Waiting, Down.
	State       string `json:"state,omitempty"`
	NetworkType string `json:"network_type,omitempty"`
	Cost        int64  `json:"cost"`
	Priority    int64  `json:"priority"`
	Passive     bool   `json:"passive,omitempty"`
	Neighbors   int64  `json:"neighbors"`
	Adjacent    int64  `json:"adjacent"`
	DR          string `json:"dr,omitempty"`
	BDR         string `json:"bdr,omitempty"`
}

// OSPFNeighborInfo is a neighbour on an interface.
type OSPFNeighborInfo struct {
	RouterID  string `json:"router_id"`
	Address   string `json:"address,omitempty"`
	Interface string `json:"interface,omitempty"`
	Priority  int64  `json:"priority"`
	// State is the adjacency's (Full, 2-Way, ExStart, ...); Role the
	// neighbour's on the link (DR, Backup, DROther).
	State    string `json:"state"`
	Role     string `json:"role,omitempty"`
	Uptime   string `json:"uptime,omitempty"`
	DeadTime string `json:"dead_time,omitempty"`
}

// OSPFRoute is a route in OSPF's routing table.
type OSPFRoute struct {
	Prefix string `json:"prefix"`
	// Type: intra-area, inter-area, external 1, external 2 (FRR's N, N IA,
	// N E1, N E2; Intra-Area, ... for OSPFv3).
	Type      string   `json:"type,omitempty"`
	Area      string   `json:"area,omitempty"`
	Cost      *int64   `json:"cost,omitempty"`
	NextHops  []string `json:"next_hops"`
	Interface []string `json:"interfaces,omitempty"`
}

// ISISResponse is the IS-IS state of the instances that run it, from FRR.
type ISISResponse struct {
	Instances []ISISInstance `json:"instances"`
}

// ISISInstance is one instance's IS-IS state. Error says why FRR could not
// be asked (not running yet, say).
type ISISInstance struct {
	Instance string `json:"instance"`
	// VRF is the VRF whose IS-IS this is, "" for the main table's.
	VRF        string              `json:"vrf,omitempty"`
	SystemID   string              `json:"system_id,omitempty"`
	Error      string              `json:"error,omitempty"`
	Neighbors  []ISISNeighborInfo  `json:"neighbors"`
	Interfaces []ISISInterfaceInfo `json:"interfaces"`
	// Routes are IS-IS's routing table, at most ISISMaxRoutes.
	Routes          []ISISRoute `json:"routes"`
	RoutesTruncated bool        `json:"routes_truncated,omitempty"`
}

// ISISMaxRoutes caps the routes in an ISISInstance.
const ISISMaxRoutes = 2000

// ISISNeighborInfo is an adjacency: the neighbour by its hostname or
// system id, on an interface, at a level.
type ISISNeighborInfo struct {
	SystemID  string `json:"system_id"`
	Interface string `json:"interface,omitempty"`
	Level     string `json:"level,omitempty"`
	State     string `json:"state"`
	HoldTime  string `json:"hold_time,omitempty"`
	SNPA      string `json:"snpa,omitempty"`
}

// ISISInterfaceInfo is an interface (circuit) IS-IS runs on.
type ISISInterfaceInfo struct {
	Name  string `json:"name"`
	State string `json:"state,omitempty"`
	Type  string `json:"type,omitempty"`  // broadcast, p2p, loopback
	Level string `json:"level,omitempty"` // L1, L2, L1L2
}

// ISISRoute is a route in IS-IS's routing table, at a level.
type ISISRoute struct {
	Prefix    string   `json:"prefix"`
	Level     string   `json:"level,omitempty"`
	Metric    *int64   `json:"metric,omitempty"`
	NextHops  []string `json:"next_hops"`
	Interface []string `json:"interfaces,omitempty"`
}

// VRRPResponse is the state of the virtual routers of the instances that
// have them, from FRR's vrrpd.
type VRRPResponse struct {
	Instances []VRRPInstance `json:"instances"`
}

// VRRPInstance is one instance's virtual routers. Error says why FRR could
// not be asked (not running yet, say).
type VRRPInstance struct {
	Instance string           `json:"instance"`
	Error    string           `json:"error,omitempty"`
	Routers  []VRRPRouterInfo `json:"routers"`
}

// VRRPRouterInfo is a virtual router: its settings as vrrpd runs them, and
// the state of its IPv4 and IPv6 halves (nil when vrrpd has none).
type VRRPRouterInfo struct {
	Interface string `json:"interface"`
	VRID      int    `json:"vrid"`
	Version   int    `json:"version"`
	Priority  int    `json:"priority"`
	Preempt   bool   `json:"preempt"`
	Shutdown  bool   `json:"shutdown"`
	// AdvertisementInterval is the configured one, in milliseconds.
	AdvertisementInterval int             `json:"advertisement_interval"`
	V4                    *VRRPFamilyInfo `json:"v4,omitempty"`
	V6                    *VRRPFamilyInfo `json:"v6,omitempty"`
}

// VRRPFamilyInfo is the state of one IP version of a virtual router.
type VRRPFamilyInfo struct {
	// State: Initialize, Backup or Master.
	State          string   `json:"state"`
	Device         string   `json:"device,omitempty"` // the macvlan device
	MAC            string   `json:"mac,omitempty"`
	PrimaryAddress string   `json:"primary_address,omitempty"`
	Addresses      []string `json:"addresses"`
	// EffectivePriority is the priority advertised.
	EffectivePriority int `json:"effective_priority"`
	// MasterAdverInterval is the master's advertisement interval (ms),
	// MasterDownInterval how long (ms) a backup waits before it takes
	// over.
	MasterAdverInterval int   `json:"master_adver_interval"`
	MasterDownInterval  int   `json:"master_down_interval"`
	AdvertisementsSent  int64 `json:"advertisements_sent"`
	AdvertisementsRecv  int64 `json:"advertisements_received"`
	Transitions         int64 `json:"transitions"`
}

// BFDResponse is the BFD sessions of the instances that run FRR's bfdd.
type BFDResponse struct {
	Instances []BFDInstance `json:"instances"`
}

// BFDInstance is one instance's BFD sessions. Error says why FRR could not
// be asked (not running yet, say).
type BFDInstance struct {
	Instance string        `json:"instance"`
	Error    string        `json:"error,omitempty"`
	Peers    []BFDPeerInfo `json:"peers"`
}

// BFDPeerInfo is a BFD session, as bfdd has it. Intervals are in
// milliseconds, Uptime and Downtime in seconds.
type BFDPeerInfo struct {
	Peer string `json:"peer"`
	// VRF is the session's VRF, "" for the main table.
	VRF              string `json:"vrf,omitempty"`
	Local            string `json:"local,omitempty"`
	Interface        string `json:"interface,omitempty"`
	Multihop         bool   `json:"multihop"`
	Profile          string `json:"profile,omitempty"`
	Status           string `json:"status"` // up, down, init, shutdown
	Diagnostic       string `json:"diagnostic,omitempty"`
	RemoteDiagnostic string `json:"remote_diagnostic,omitempty"`
	Uptime           int64  `json:"uptime,omitempty"`
	Downtime         int64  `json:"downtime,omitempty"`
	// The local and the peer's timers.
	DetectMultiplier       int `json:"detect_multiplier"`
	ReceiveInterval        int `json:"receive_interval"`
	TransmitInterval       int `json:"transmit_interval"`
	RemoteDetectMultiplier int `json:"remote_detect_multiplier"`
	RemoteReceiveInterval  int `json:"remote_receive_interval"`
	RemoteTransmitInterval int `json:"remote_transmit_interval"`
}

// NTPResponse is the NTP state of the instances that run chrony.
type NTPResponse struct {
	Instances []NTPInstance `json:"instances"`
}

// NTPInstance is one instance's chronyd: its sources, how it keeps time
// (tracking) and what it served (serverstats), the last two as chronyc
// prints them. Error says why chronyd could not be asked.
type NTPInstance struct {
	Instance    string      `json:"instance"`
	Error       string      `json:"error,omitempty"`
	Sources     []NTPSource `json:"sources"`
	Tracking    []NTPField  `json:"tracking"`
	ServerStats []NTPField  `json:"server_stats"`
}

// NTPSource is a time source as chronyd has it. Times are in seconds,
// Frequency and FreqSkew in ppm.
type NTPSource struct {
	Address string `json:"address"`
	// Name is the server or pool name in chrony.conf the address is from;
	// empty for an address configured as one (or chrony before 4.4).
	Name    string  `json:"name,omitempty"`
	Mode    string  `json:"mode"`  // server, peer, refclock
	State   string  `json:"state"` // selected, combined, not combined, unusable, falseticker, too variable
	Stratum int     `json:"stratum"`
	Poll    float64 `json:"poll"`
	// Reach is the register of the last 8 polls answered (0377: all).
	Reach     int     `json:"reach"`
	LastRx    int64   `json:"last_rx"`
	Offset    float64 `json:"offset"`
	Error     float64 `json:"error"`
	Samples   int     `json:"samples"`
	Span      int64   `json:"span"`
	Frequency float64 `json:"frequency"`
	FreqSkew  float64 `json:"freq_skew"`
	StdDev    float64 `json:"std_dev"`
	// Auth is NTS or SK (a symmetric key); empty when none.
	Auth string `json:"auth,omitempty"`
}

// NTPField is one line of chronyc's output.
type NTPField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// NAT64Response is the NAT64 state of the instances that translate (Jool).
type NAT64Response struct {
	Instances []NAT64Instance `json:"instances"`
}

// NAT64Instance is one instance's Jool: its prefix, the loop devices'
// pool4 addresses, the sessions (at most MaxNAT64Sessions of them;
// SessionCounts has them all, per protocol) and Jool's counters. Error
// says why Jool could not be asked.
type NAT64Instance struct {
	Instance      string         `json:"instance"`
	Error         string         `json:"error,omitempty"`
	Prefix        string         `json:"prefix"`
	Pool4         []NAT64Pool4   `json:"pool4"`
	Sessions      []NAT64Session `json:"sessions"`
	SessionCounts map[string]int `json:"session_counts"`
	Stats         []NAT64Stat    `json:"stats"`
}

// MaxNAT64Sessions is how many sessions an NAT64Instance lists.
const MaxNAT64Sessions = 1000

// NAT64Pool4 is the pool4 address of an interface with 464XLAT.
type NAT64Pool4 struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
}

// NAT64Session is a Jool session: the IPv6 client and the address it
// sent to (in the prefix), and the IPv4 pool4 address and destination
// they are translated to. Expires is as Jool prints it; State is TCP's.
type NAT64Session struct {
	Protocol  string `json:"protocol"`
	Source6   string `json:"source6"`
	Port6     string `json:"port6"`
	Dest6     string `json:"dest6"`
	DestPort6 string `json:"dest_port6"`
	Source4   string `json:"source4"`
	Port4     string `json:"port4"`
	Dest4     string `json:"dest4"`
	DestPort4 string `json:"dest_port4"`
	Expires   string `json:"expires"`
	State     string `json:"state,omitempty"`
}

// NAT64Stat is one of Jool's counters, with its explanation.
type NAT64Stat struct {
	Name        string `json:"name"`
	Value       uint64 `json:"value"`
	Explanation string `json:"explanation,omitempty"`
}

// An HA host's state (HAStatus.State). Only an active host's traffic
// interfaces are open.
const (
	// HAActive forwards and answers.
	HAActive = "active"
	// HAStandby is closed, with a quorum: it could take over.
	HAStandby = "standby"
	// HAFenced is closed with neither its peer nor a vote.
	HAFenced = "fenced"
	// HAStale is closed for good: a primary taken over by a promotion,
	// until it gets the document of the secondary it now is.
	HAStale = "stale"
)

// Watchdogs an HA host may have (HAStatus.Watchdog).
const (
	HAWatchdogHardware = "hardware"
	HAWatchdogSoft     = "softdog"
	HAWatchdogNone     = "none"
)

// HAStatus is an HA host's state (GET /v1/ha); Node is empty when the
// host is not in a pair.
type HAStatus struct {
	Node string `json:"node,omitempty"`
	// State is HAActive, HAStandby, HAFenced or HAStale.
	State string `json:"state,omitempty"`
	// Term counts the pair's activations: the highest one this host knows.
	Term      int64      `json:"term,omitempty"`
	PeerAlive bool       `json:"peer_alive"`
	PeerSeen  *time.Time `json:"peer_seen,omitempty"`
	// VoteUntil is when the witness's (or the console's) vote ends.
	VoteUntil *time.Time `json:"vote_until,omitempty"`
	// PromiseUntil is when the standby's promise to stay closed ends, on
	// the active host.
	PromiseUntil *time.Time `json:"promise_until,omitempty"`
	// Watchdog is what resets this host if its agent hangs while open.
	Watchdog string `json:"watchdog,omitempty"`
	// Epoch is the pair's (fwconfig.HA.Epoch) in the applied document.
	Epoch int64 `json:"epoch,omitempty"`
	// Health and PeerHealth are the monitored interfaces with a carrier
	// on this host and its peer, of Monitored; -1: not known yet.
	Health     int `json:"health"`
	PeerHealth int `json:"peer_health"`
	Monitored  int `json:"monitored"`
	// DHCP is how each instance's DHCP leases reach the peer.
	DHCP []HADHCPSync `json:"dhcp,omitempty"`
	// LinkSeen and MgmtSeen are the peer's last answers over the HA link
	// and over management: a pair heard on one path alone has lost its
	// redundancy.
	LinkSeen *time.Time `json:"link_seen,omitempty"`
	MgmtSeen *time.Time `json:"mgmt_seen,omitempty"`
	// WitnessSeen is the last vote from the witness (not the console's).
	WitnessSeen *time.Time `json:"witness_seen,omitempty"`
	// Version is this host's release, PeerVersion the peer's as its
	// heartbeats tell it ("" from a release before they did).
	Version     string `json:"version,omitempty"`
	PeerVersion string `json:"peer_version,omitempty"`
}

// HADHCPSync is how an instance's DHCP leases reach the HA peer: the last
// batch the peer took from this host (Sent, as the active host) or this
// host took from the peer (Received), and the last failure to send, until
// a batch goes through.
type HADHCPSync struct {
	Instance string     `json:"instance"`
	Sent     *time.Time `json:"sent,omitempty"`
	Received *time.Time `json:"received,omitempty"`
	Error    string     `json:"error,omitempty"`
}

// HAHeartbeatRequest is an HA host's beat to its peer: what it is, and
// that it wants the peer's promise to stay closed. Health is its monitored
// interfaces with a carrier, -1 for not known yet.
type HAHeartbeatRequest struct {
	Node   string `json:"node"`
	Epoch  int64  `json:"epoch"`
	Term   int64  `json:"term"`
	Active bool   `json:"active"`
	Health int    `json:"health"`
	// VoteMS, on a handover: what is left of this host's vote, which it
	// has given up and the peer takes over.
	VoteMS int `json:"vote_ms,omitempty"`
	// Stopping, on a handover: the sender's agent is stopping (a restart,
	// an update, a reboot), not handing over by choice, so a secondary
	// with preempt hands back once the primary is back.
	Stopping bool `json:"stopping,omitempty"`
	// Version is the sender's release.
	Version string `json:"version,omitempty"`
}

// HADHCPRequest carries an instance's DHCP leases from an HA pair's
// active host to its standby (POST /v1/ha/dhcp, the pair's secret): the
// leases changed since the last batch, or all of them (Snapshot), as the
// DHCP server writes them (dhcpd.Lease). Term is the sender's.
type HADHCPRequest struct {
	Instance string          `json:"instance"`
	Term     int64           `json:"term"`
	Snapshot bool            `json:"snapshot,omitempty"`
	Leases   json.RawMessage `json:"leases,omitempty"`
}

// HADHCPReply says how many leases the standby took.
type HADHCPReply struct {
	Applied int `json:"applied"`
}

// HAHeartbeat is an HA host's answer to its peer's heartbeat.
type HAHeartbeat struct {
	Node   string `json:"node"`
	Epoch  int64  `json:"epoch"`
	Term   int64  `json:"term"`
	Active bool   `json:"active"`
	Health int    `json:"health"`
	// PromiseMS, if not 0: the host stays closed for that long.
	PromiseMS int `json:"promise_ms,omitempty"`
	// Version is the answering host's release.
	Version string `json:"version,omitempty"`
}

// HAPeerConfig is where the host's portitor-config copies the pair's
// configuration from while it is the secondary, or stale (GET
// /v1/ha/peer-config): the peer's portitor-config and the pair's secret.
type HAPeerConfig struct {
	Node        string `json:"node"`
	Stale       bool   `json:"stale"`
	Epoch       int64  `json:"epoch"`
	PeerAlive   bool   `json:"peer_alive"`
	URL         string `json:"url"`
	Fingerprint string `json:"fingerprint"`
	Secret      string `json:"secret"`
}

// HAVoteRequest grants an HA host the witness's vote for Seconds.
type HAVoteRequest struct {
	Seconds int `json:"seconds"`
}

// HACertificate is an ACME certificate an HA host holds, for its standby
// peer (GET /v1/ha/certificates, the pair's secret).
type HACertificate struct {
	Instance string `json:"instance"`
	Name     string `json:"name"`
	acme.Raw
}

// OpenVPNResponse is the state of the instances' OpenVPN servers.
type OpenVPNResponse struct {
	Servers []OpenVPNServer `json:"servers"`
}

// OpenVPNServer is one OpenVPN process: its device and protocol, whether
// the agent is connected to its management socket, and its clients.
type OpenVPNServer struct {
	Instance  string          `json:"instance"`
	Interface string          `json:"interface"`
	Device    string          `json:"device"`
	Proto     string          `json:"proto"`
	Connected bool            `json:"connected"`
	Error     string          `json:"error,omitempty"`
	Clients   []OpenVPNClient `json:"clients"`
}

// OpenVPNClient is a connected client, as OpenVPN's status lists it.
// Source says what checked the password: "local" or an LDAP server's name.
type OpenVPNClient struct {
	ID          int64     `json:"id"`
	User        string    `json:"user"`
	RealAddress string    `json:"real_address"`
	Address     string    `json:"address,omitempty"`
	Address6    string    `json:"address6,omitempty"`
	RxBytes     int64     `json:"rx_bytes"`
	TxBytes     int64     `json:"tx_bytes"`
	Since       time.Time `json:"since"`
	Cipher      string    `json:"cipher,omitempty"`
	Source      string    `json:"source,omitempty"`
}

// IPsecResponse is the state of the instances' IPsec tunnels (GET
// /v1/ipsec), from each charon's VICI socket.
type IPsecResponse struct {
	Instances []IPsecInstance `json:"instances"`
}

// IPsecInstance is one instance's charon: its error when it can't be
// asked, and its IKE SAs.
type IPsecInstance struct {
	Instance string    `json:"instance"`
	Error    string    `json:"error,omitempty"`
	SAs      []IPsecSA `json:"sas"`
}

// IPsecSA is an IKE SA: its tunnel (the ipsec interface, named after its
// connection), the ends, the algorithms and its IPsec SAs. Established and
// Rekey are seconds: since it was set up, and to its rekeying.
type IPsecSA struct {
	ID         string `json:"id"`
	Interface  string `json:"interface"`
	State      string `json:"state"`
	LocalHost  string `json:"local_host"`
	LocalID    string `json:"local_id"`
	RemoteHost string `json:"remote_host"`
	RemoteID   string `json:"remote_id"`
	// User is a remote-access client's: who logged in (its EAP identity,
	// or its certificate's CN), and VirtualIPs its addresses.
	User        string         `json:"user,omitempty"`
	VirtualIPs  []string       `json:"virtual_ips,omitempty"`
	Algorithms  string         `json:"algorithms,omitempty"`
	Established int64          `json:"established"`
	Rekey       int64          `json:"rekey"`
	Children    []IPsecChildSA `json:"children"`
}

// IPsecChildSA is an IPsec SA: its traffic selectors, algorithm and
// traffic since it was installed.
type IPsecChildSA struct {
	ID         string   `json:"id"`
	State      string   `json:"state"`
	Algorithm  string   `json:"algorithm,omitempty"`
	Encap      bool     `json:"encap,omitempty"`
	LocalTS    []string `json:"local_ts"`
	RemoteTS   []string `json:"remote_ts"`
	BytesIn    uint64   `json:"bytes_in"`
	BytesOut   uint64   `json:"bytes_out"`
	PacketsIn  uint64   `json:"packets_in"`
	PacketsOut uint64   `json:"packets_out"`
	Installed  int64    `json:"installed"`
}

// OpenVPNCA is the CA a client of an instance's OpenVPN server trusts:
// the root of the server certificate's chain, and the name it verifies
// (the certificate's CN).
type OpenVPNCA struct {
	CA         string `json:"ca"`
	CommonName string `json:"common_name"`
}

// IPsecCA is what a client of a remote-access IPsec tunnel needs: the
// server's IKE identity (the name to connect to and check), and the CA of
// its certificate's chain when it is self-signed (empty: a system CA).
type IPsecCA struct {
	Identity string `json:"identity"`
	CA       string `json:"ca,omitempty"`
}

// IPsecResetRequest ends an IPsec tunnel's SAs: all of them, or a
// remote-access user's.
type IPsecResetRequest struct {
	Instance  string `json:"instance"`
	Interface string `json:"interface"`
	User      string `json:"user,omitempty"`
}

// IPsecResetResponse says how many IKE SAs ended.
type IPsecResetResponse struct {
	Ended int `json:"ended"`
}

// DirectoryLoginsResponse are the OpenVPN logins, through the directory,
// of users portitor-config doesn't have, for it to copy.
type DirectoryLoginsResponse struct {
	Logins []DirectoryLogin `json:"logins"`
}

// DirectoryLogin is one such login: the user, the directory server that
// checked the password, and what it has of the user.
type DirectoryLogin struct {
	ID          int64     `json:"id"`
	Time        time.Time `json:"time"`
	User        string    `json:"user"`
	Server      string    `json:"server"`
	DN          string    `json:"dn"`
	Email       string    `json:"email,omitempty"`
	DisplayName string    `json:"display_name,omitempty"`
	Groups      []string  `json:"groups,omitempty"`
}
