// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agentapi

import "github.com/abundo/portitor/internal/events"

// Event and Alarm are events' (internal/events).
type (
	Event = events.Event
	Alarm = events.Alarm
)

// EventsResponse is GET /v1/events: the events after the cursor asked for,
// oldest first, or before it (newest first) with before.
type EventsResponse struct {
	Events []Event `json:"events"`
}

// AlarmsResponse is GET /v1/alarms: the open alarms.
type AlarmsResponse struct {
	Alarms []Alarm `json:"alarms"`
}

// AlarmAction is POST /v1/alarms/ack and /v1/alarms/clear.
type AlarmAction struct {
	Kind     string `json:"kind"`
	Instance string `json:"instance,omitempty"`
	Key      string `json:"key,omitempty"`
	User     string `json:"user,omitempty"`
}

// EventPost is POST /v1/events: portitor-config's own event. Action may be
// raise or clear for an alarm kind.
type EventPost struct {
	Kind     string            `json:"kind"`
	Instance string            `json:"instance,omitempty"`
	Key      string            `json:"key,omitempty"`
	Message  string            `json:"message"`
	Details  map[string]string `json:"details,omitempty"`
	Action   string            `json:"action,omitempty"`
	User     string            `json:"user,omitempty"`
}
