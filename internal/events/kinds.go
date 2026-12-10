// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package events is the Notification Center's model: the kinds of events,
// their journal entries (written by journald's native protocol, read with
// journalctl), and the alarms' state as pure functions over events. The
// design is dev/design-notifications.md.
package events

// Severities, worst last.
const (
	Info     = "info"
	Warning  = "warning"
	Error    = "error"
	Critical = "critical"
)

// Severities lists them in order.
var Severities = []string{Info, Warning, Error, Critical}

// Alarm modes: how an event of a kind is kept.
const (
	// ModeNone: a plain event, no state.
	ModeNone = "none"
	// ModeClear: an alarm until its condition is gone.
	ModeClear = "clear"
	// ModeAck: an alarm until acknowledged.
	ModeAck = "ack"
	// ModeAckClear: an alarm until both cleared and acknowledged.
	ModeAckClear = "ack-and-clear"
)

// Modes lists them.
var Modes = []string{ModeNone, ModeClear, ModeAck, ModeAckClear}

// Actions of an event of an alarm kind.
const (
	ActionRaise = "raise"
	ActionClear = "clear"
	ActionAck   = "ack"
)

// Kind is a registered kind of event with its defaults, which the
// configuration's notifications event list overrides.
type Kind struct {
	Name     string
	Severity string
	Mode     string
	// Instance: the kind may be about a virtual firewall.
	Instance    bool
	Description string
}

// Kinds are every kind of event, in the order the GUI lists them. Append
// only: a name is in configurations (notifications event) and journals.
// The YANG typedef event-kind holds the same names (TestKindsInYANG).
var Kinds = []Kind{
	{"integrity.changed", Warning, ModeAckClear, false, "A file that should not change has changed"},
	{"ha.failover", Critical, ModeAck, false, "The firewall cluster changed its active host"},
	{"ha.fenced", Critical, ModeClear, false, "This host is fenced from the cluster"},
	{"ha.peer-lost", Error, ModeClear, false, "The cluster's other host is not heard"},
	{"ha.witness-lost", Warning, ModeClear, false, "The cluster's witness is not heard"},
	{"apply.failed", Error, ModeAck, false, "A configuration could not be applied"},
	{"apply.rolled-back", Warning, ModeAck, false, "A configuration was rolled back"},
	{"acme.renew-failed", Error, ModeClear, true, "A certificate could not be renewed"},
	{"dhcp-client.no-lease", Warning, ModeClear, true, "An interface's DHCP client has no lease"},
	{"link.down", Warning, ModeClear, true, "An enabled interface has no carrier"},
	{"ipsec.down", Warning, ModeClear, true, "An IPsec tunnel is down"},
	{"bgp.down", Warning, ModeClear, true, "A BGP session is down"},
	{"ospf.down", Warning, ModeClear, true, "An OSPF neighbour is lost"},
	{"iplist.failed", Warning, ModeClear, false, "An IP list could not be downloaded"},
	{"dnsblocklist.failed", Warning, ModeClear, true, "A DNS blocklist could not be downloaded"},
	{"ids-ruleset.failed", Warning, ModeClear, false, "The IDS ruleset could not be downloaded"},
	{"disk.full", Error, ModeClear, false, "A filesystem is nearly full"},
	{"commit.failed", Error, ModeAck, false, "A commit failed"},
	{"replica.not-copied", Warning, ModeClear, false, "The cluster's replica has not copied the configuration"},
	{"maintenance.failed", Error, ModeAck, false, "A maintenance run failed"},
	{"directory.sync-failed", Warning, ModeClear, false, "The directory could not be read"},
	{"login.locked", Warning, ModeNone, false, "A user's logins are refused after failures"},
	{"gui.error", Error, ModeNone, true, "An error shown in the GUI"},
	{"notify.failed", Error, ModeClear, false, "Notifications could not be sent to a target"},
	{"nic.rename-pending", Warning, ModeClear, false, "A NIC rename waits for the firewall's reboot"},
	{"nic.rename-failed", Error, ModeClear, false, "A NIC rename could not be committed after the reboot"},
}

// KindOf finds a kind by name.
func KindOf(name string) (Kind, bool) {
	for _, k := range Kinds {
		if k.Name == name {
			return k, true
		}
	}
	return Kind{}, false
}

// Override is a kind's severity and mode as configured; "" keeps the
// default.
type Override struct {
	Severity string `json:"severity,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

// Effective is the kind with the overrides applied.
func (k Kind) Effective(o map[string]Override) Kind {
	if v, ok := o[k.Name]; ok {
		if v.Severity != "" {
			k.Severity = v.Severity
		}
		if v.Mode != "" {
			k.Mode = v.Mode
		}
	}
	return k
}

// SeverityRank orders severities (unknown 0, like info).
func SeverityRank(s string) int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return 0
}

// Priority is the journal's PRIORITY of a severity.
func Priority(s string) string {
	switch s {
	case Critical:
		return "2"
	case Error:
		return "3"
	case Warning:
		return "4"
	}
	return "6"
}
