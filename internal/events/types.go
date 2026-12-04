// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package events

import "time"

// Event is one entry of the Notification Center: something that happened
// on a firewall, kept in its journal (internal/events).
type Event struct {
	// ID is the journal's cursor: opaque, ordered per firewall.
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"`
	Severity string    `json:"severity"`
	Firewall string    `json:"firewall,omitempty"` // set by portitor-config
	Instance string    `json:"instance,omitempty"` // "" the firewall itself
	// Key is what an alarm is about (a file, a certificate, an interface).
	Key     string            `json:"key,omitempty"`
	Message string            `json:"message"`
	Details map[string]string `json:"details,omitempty"`
	// Action is raise, clear or ack for an alarm, "" for a plain event.
	Action string `json:"action,omitempty"`
	User   string `json:"user,omitempty"`
}

// Alarm is the state of one (kind, instance, key): raised until it closes,
// which its mode decides (cleared, acknowledged, or both).
type Alarm struct {
	Kind     string            `json:"kind"`
	Severity string            `json:"severity"`
	Mode     string            `json:"mode"`
	Firewall string            `json:"firewall,omitempty"`
	Instance string            `json:"instance,omitempty"`
	Key      string            `json:"key,omitempty"`
	Message  string            `json:"message"`
	Details  map[string]string `json:"details,omitempty"`
	First    time.Time         `json:"first"`
	Last     time.Time         `json:"last"`
	Count    int               `json:"count"`
	Cleared  *time.Time        `json:"cleared,omitempty"`
	Acked    *time.Time        `json:"acked,omitempty"`
	AckedBy  string            `json:"acked_by,omitempty"`
}
