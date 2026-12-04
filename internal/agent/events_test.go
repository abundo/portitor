// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/events"
)

func TestIntegrityAlarms(t *testing.T) {
	var sent []string
	a := &Agent{events: events.NewMemory(func(f map[string]string) error {
		sent = append(sent, f[events.FieldAction]+" "+f[events.FieldKey])
		return nil
	})}
	a.integrityEvent(agentapi.IntegrityEvent{Path: "/etc/a", Event: "found", Kind: "modified"}, "diff")
	a.integrityEvent(agentapi.IntegrityEvent{Path: "/etc/b", Event: "found", Kind: "added"}, "")
	a.integrityEvent(agentapi.IntegrityEvent{Path: "/etc/a", Event: "resolved"}, "")
	if al := a.events.Alarms(); len(al) != 2 || al[0].Details["change"] == "" {
		t.Fatalf("%+v", al) // resolved but not acknowledged: still open
	}
	a.integrityEvent(agentapi.IntegrityEvent{Path: "/etc/b", Event: "acknowledged"}, "by anna: expected")
	a.integrityEvent(agentapi.IntegrityEvent{Event: "rebaselined"}, "after an update")
	if al := a.events.Alarms(); len(al) != 0 {
		t.Fatalf("%+v", al)
	}
	want := "raise /etc/a,raise /etc/b,clear /etc/a,clear /etc/b,ack /etc/b,ack /etc/a"
	if got := strings.Join(sent, ","); got != want {
		t.Errorf("%s", got)
	}
}
