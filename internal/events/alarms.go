// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package events

import (
	"cmp"
	"slices"
)

// AlarmKey names an alarm.
func AlarmKey(kind, instance, key string) string {
	return kind + "\x00" + instance + "\x00" + key
}

// Alarms are the open alarms by AlarmKey: the state the journal's alarm
// events leave, kept beside it in a file (the journal may rotate away the
// raise of an alarm still open).
type Alarms map[string]Alarm

// Apply takes one event into the state, with its kind's effective mode,
// and says whether the state changed. A raise of an open alarm counts it
// again and opens it anew (its clear and ack undone: the condition is
// back); an alarm closes, leaving the state, when its mode is met.
func (as Alarms) Apply(e Event, mode string) bool {
	if mode == ModeNone || mode == "" {
		return false
	}
	k := AlarmKey(e.Kind, e.Instance, e.Key)
	a, open := as[k]
	switch e.Action {
	case ActionRaise:
		if !open {
			a = Alarm{Kind: e.Kind, Instance: e.Instance, Key: e.Key, First: e.Time}
		}
		a.Severity, a.Mode, a.Message, a.Details = e.Severity, mode, e.Message, e.Details
		a.Last = e.Time
		a.Count++
		a.Cleared, a.Acked, a.AckedBy = nil, nil, ""
	case ActionClear:
		if !open || a.Cleared != nil {
			return false
		}
		t := e.Time
		a.Cleared = &t
	case ActionAck:
		if !open || a.Acked != nil || mode == ModeClear {
			return false
		}
		t := e.Time
		a.Acked, a.AckedBy = &t, e.User
	default:
		return false
	}
	a.Mode = mode
	if Closed(a) {
		delete(as, k)
	} else {
		as[k] = a
	}
	return true
}

// Closed: the alarm's mode is met.
func Closed(a Alarm) bool {
	switch a.Mode {
	case ModeClear:
		return a.Cleared != nil
	case ModeAck:
		return a.Acked != nil
	case ModeAckClear:
		return a.Cleared != nil && a.Acked != nil
	}
	return true
}

// Sorted lists the alarms, worst and newest first.
func (as Alarms) Sorted() []Alarm {
	out := make([]Alarm, 0, len(as))
	for _, a := range as {
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y Alarm) int {
		return cmp.Or(
			cmp.Compare(SeverityRank(y.Severity), SeverityRank(x.Severity)),
			y.Last.Compare(x.Last),
			cmp.Compare(AlarmKey(x.Kind, x.Instance, x.Key), AlarmKey(y.Kind, y.Instance, y.Key)))
	})
	return out
}
