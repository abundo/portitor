// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/events"
	"github.com/abundo/portitor/internal/fwconfig"
)

// newEvents opens the firewall's events (<state_dir>/alarms.json, the
// journal); a dry run keeps them in memory and logs them.
func newEvents(cfg *Config) *events.Store {
	if cfg.DryRun {
		return events.NewMemory(func(f map[string]string) error {
			slog.Info("event", "kind", f[events.FieldKind], "action", f[events.FieldAction], "message", f["MESSAGE"])
			return nil
		})
	}
	s, err := events.Open(filepath.Join(cfg.Paths.StateDir, "alarms.json"), func(err error) {
		slog.Warn("events", "err", err)
	})
	if err != nil {
		slog.Warn("events: the open alarms can't be read; starting without", "err", err)
	}
	return s
}

// setEventOverrides takes the document's overrides of the kinds.
func (a *Agent) setEventOverrides(doc *fwconfig.Document) {
	for _, in := range doc.Instances {
		if in.Default {
			a.defaultName.Store(in.Name)
		}
	}
	o := map[string]events.Override{}
	for _, e := range doc.Events {
		o[e.Kind] = events.Override{Severity: e.Severity, Mode: e.Mode}
	}
	a.events.SetOverrides(o)
}

// integrityEvent is the integrity checks' alert: a finding is an alarm by
// its path, cleared when it is resolved or written back, and acknowledged
// and cleared when it is accepted; a new baseline closes them all.
func (a *Agent) integrityEvent(ev agentapi.IntegrityEvent, detail string) {
	const kind = "integrity.changed"
	var details map[string]string
	if detail != "" {
		if len(detail) > 8000 {
			detail = detail[:8000] + "\n..."
		}
		details = map[string]string{"detail": detail}
	}
	switch ev.Event {
	case "found", "changed":
		what := ev.Kind
		if what == "" {
			what = "changed"
		}
		d := details
		if d == nil {
			d = map[string]string{}
		}
		d["change"] = what
		a.events.Raise(kind, "", ev.Path, fmt.Sprintf("%s: %s", ev.Path, what), d)
	case "resolved":
		a.events.Clear(kind, "", ev.Path, ev.Path+": as expected again", "")
	case "overwritten":
		a.events.Clear(kind, "", ev.Path, ev.Path+": written back", "")
	case "acknowledged":
		user := strings.TrimPrefix(strings.SplitN(detail, ":", 2)[0], "by ")
		a.events.Clear(kind, "", ev.Path, ev.Path+": accepted "+detail, user)
		a.events.Ack(kind, "", ev.Path, user)
	case "rebaselined":
		for _, al := range a.events.Alarms() {
			if al.Kind == kind {
				a.events.Clear(kind, "", al.Key, al.Key+": taken into the baseline "+detail, "")
				a.events.Ack(kind, "", al.Key, "update")
			}
		}
	}
}

// Events is GET /v1/events.
func (a *Agent) Events(ctx context.Context, q events.Query) (agentapi.EventsResponse, error) {
	if a.cfg.DryRun {
		return agentapi.EventsResponse{Events: []agentapi.Event{}}, nil
	}
	evs, err := events.Read(ctx, q)
	return agentapi.EventsResponse{Events: evs}, err
}

// PostEvent is POST /v1/events: portitor-config's own event.
func (a *Agent) PostEvent(p agentapi.EventPost) error {
	if _, ok := events.KindOf(p.Kind); !ok {
		return fmt.Errorf("unknown kind of event %q", p.Kind)
	}
	if p.Message == "" && p.Action != events.ActionClear {
		return errors.New("an event needs a message")
	}
	switch p.Action {
	case "":
		a.events.Event(p.Kind, p.Instance, p.Key, p.Message, p.Details)
	case events.ActionRaise:
		a.events.Raise(p.Kind, p.Instance, p.Key, p.Message, p.Details)
	case events.ActionClear:
		a.events.Clear(p.Kind, p.Instance, p.Key, p.Message, p.User)
	default:
		return fmt.Errorf("unknown action %q", p.Action)
	}
	return nil
}

// AckAlarm and ClearAlarm are POST /v1/alarms/ack and /v1/alarms/clear,
// by a person: an alarm closes when its mode is met.
func (a *Agent) AckAlarm(r agentapi.AlarmAction) error {
	if !a.events.Open(r.Kind, r.Instance, r.Key) {
		return errNotFound{"no such open alarm"}
	}
	if !a.events.Ack(r.Kind, r.Instance, r.Key, r.User) {
		return errors.New("the alarm is acknowledged already, or closes when its condition is gone")
	}
	return nil
}

func (a *Agent) ClearAlarm(r agentapi.AlarmAction) error {
	if !a.events.Open(r.Kind, r.Instance, r.Key) {
		return errNotFound{"no such open alarm"}
	}
	a.events.Clear(r.Kind, r.Instance, r.Key, "cleared by "+r.User, r.User)
	return nil
}

// eventQuery is GET /v1/events' query string.
func eventQuery(get func(string) string, all func(string) []string) events.Query {
	q := events.Query{After: get("after"), Before: get("before"), Kinds: all("kind"),
		MinSeverity: get("severity"), Text: get("q")}
	if vs := all("instance"); len(vs) > 0 {
		q.Instances = vs
	}
	q.Limit, _ = strconv.Atoi(get("limit"))
	for k, t := range map[string]*time.Time{"since": &q.Since, "until": &q.Until} {
		if v := get(k); v != "" {
			if p, err := time.Parse(time.RFC3339, v); err == nil {
				*t = p
			}
		}
	}
	return q
}

// downloadAlarm raises kind once when a download of what failed, and
// clears it when one succeeds.
func (a *Agent) downloadAlarm(kind, instance, key, what string, err error) {
	msg := ""
	if err != nil {
		msg = fmt.Sprintf("%s could not be downloaded: %v", what, err)
	}
	a.events.Set(err != nil, kind, instance, key, msg, what+" was downloaded", nil)
}

// eventInstance is an instance's name in its events: "" for the default
// instance, which is the firewall itself.
// It takes no lock, so code holding any may call it.
func (a *Agent) eventInstance(name string) string {
	if d, _ := a.defaultName.Load().(string); d == name {
		return ""
	}
	return name
}
