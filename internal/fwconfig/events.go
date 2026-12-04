// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import (
	"slices"

	"github.com/abundo/portitor/internal/events"
)

// EventOverride is a kind of event's severity and alarm mode as configured
// (notifications event); "" keeps the kind's default (events.Kinds).
type EventOverride struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

func (v *validator) events(l []EventOverride) {
	seen := map[string]bool{}
	for _, e := range l {
		if _, ok := events.KindOf(e.Kind); !ok {
			v.addf("notifications: unknown kind of event %q", e.Kind)
			continue
		}
		if seen[e.Kind] {
			v.addf("notifications: event %s twice", e.Kind)
		}
		seen[e.Kind] = true
		if e.Severity != "" && !slices.Contains(events.Severities, e.Severity) {
			v.addf("notifications: event %s: unknown severity %q", e.Kind, e.Severity)
		}
		if e.Mode != "" && !slices.Contains(events.Modes, e.Mode) {
			v.addf("notifications: event %s: unknown alarm mode %q", e.Kind, e.Mode)
		}
	}
}
