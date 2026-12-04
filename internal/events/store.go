// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package events

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Store is a firewall's events (a nil Store records nothing): it writes them to the journal and keeps the
// open alarms in a file (<state_dir>/alarms.json).
type Store struct {
	mu        sync.Mutex
	path      string
	alarms    Alarms
	overrides map[string]Override
	// send writes an event's journal fields (Send; a fake in tests).
	send func(map[string]string) error
	now  func() time.Time
	// onError reports what couldn't be written (the agent's log).
	onError func(error)
}

// Open reads the open alarms from path (none when it doesn't exist).
func Open(path string, onError func(error)) (*Store, error) {
	s := &Store{path: path, alarms: Alarms{}, send: Send, now: time.Now, onError: onError}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return s, err
	default:
		var l []Alarm
		if err := json.Unmarshal(b, &l); err != nil {
			return s, fmt.Errorf("%s: %w", path, err)
		}
		for _, a := range l {
			s.alarms[AlarmKey(a.Kind, a.Instance, a.Key)] = a
		}
	}
	return s, nil
}

// NewMemory is a Store without a file or journal, for tests and dry runs:
// sent events go to send.
func NewMemory(send func(map[string]string) error) *Store {
	return &Store{alarms: Alarms{}, send: send, now: time.Now}
}

// SetOverrides takes the configuration's overrides of the kinds.
func (s *Store) SetOverrides(o map[string]Override) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.overrides = o
}

// Kind is a kind with the overrides applied; ok false for an unknown name.
func (s *Store) Kind(name string) (Kind, bool) {
	k, ok := KindOf(name)
	if !ok {
		return k, false
	}
	if s == nil {
		return k, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return k.Effective(s.overrides), true
}

// Event records a plain event (or, for a kind configured as an alarm, a
// raise).
func (s *Store) Event(kind, instance, key, msg string, details map[string]string) {
	s.record(Event{Kind: kind, Instance: instance, Key: key, Message: msg, Details: details}, "")
}

// Raise raises the alarm (kind, instance, key); a kind configured as no
// alarm records a plain event.
func (s *Store) Raise(kind, instance, key, msg string, details map[string]string) {
	s.record(Event{Kind: kind, Instance: instance, Key: key, Message: msg, Details: details}, ActionRaise)
}

// Clear clears the alarm: its condition is gone. Nothing is recorded when
// it isn't open, so a condition checked again and again doesn't fill the
// journal.
func (s *Store) Clear(kind, instance, key, msg, user string) {
	s.record(Event{Kind: kind, Instance: instance, Key: key, Message: msg, User: user}, ActionClear)
}

// Ack acknowledges the alarm; false when it isn't open or can't be
// acknowledged (its mode is clear).
func (s *Store) Ack(kind, instance, key, user string) bool {
	return s.record(Event{Kind: kind, Instance: instance, Key: key, User: user,
		Message: "acknowledged by " + user}, ActionAck)
}

// record applies e and writes it to the journal, and the alarms when they
// changed; it says whether anything was recorded.
func (s *Store) record(e Event, action string) bool {
	if s == nil {
		return false
	}
	k, ok := KindOf(e.Kind)
	if !ok {
		s.report(fmt.Errorf("event of unknown kind %q", e.Kind))
		return false
	}
	s.mu.Lock()
	k = k.Effective(s.overrides)
	e.Severity = k.Severity
	e.Time = s.now()
	alarm := k.Mode != ModeNone
	if alarm {
		e.Action = action
		if e.Action == "" {
			e.Action = ActionRaise
		}
	} else if action != "" && action != ActionRaise {
		s.mu.Unlock()
		return false // a clear or ack of no alarm
	}
	var save []byte
	if alarm {
		a, open := s.alarms[AlarmKey(e.Kind, e.Instance, e.Key)]
		if e.Action != ActionRaise {
			if !open {
				s.mu.Unlock()
				return false
			}
			if e.Message == "" {
				e.Message = a.Message
			}
			if e.Action == ActionClear {
				e.Severity = Info
			}
		}
		if !s.alarms.Apply(e, k.Mode) {
			s.mu.Unlock()
			return false
		}
		save, _ = json.MarshalIndent(s.alarms.Sorted(), "", "  ")
	}
	path := s.path
	s.mu.Unlock()
	if save != nil && path != "" {
		if err := writeAtomic(path, save); err != nil {
			s.report(err)
		}
	}
	if s.send != nil {
		if err := s.send(Fields(e)); err != nil {
			s.report(fmt.Errorf("journal: %w (event %s %s)", err, e.Kind, e.Message))
		}
	}
	return true
}

func (s *Store) report(err error) {
	if s.onError != nil {
		s.onError(err)
	}
}

// Alarms are the open alarms, worst and newest first.
func (s *Store) Alarms() []Alarm {
	if s == nil {
		return []Alarm{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.alarms.Sorted()
}

// Open says whether the alarm is open.
func (s *Store) Open(kind, instance, key string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.alarms[AlarmKey(kind, instance, key)]
	return ok
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".alarms-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Set raises the alarm when cond holds and it isn't open, and clears it
// when cond doesn't and it is: for a condition looked at on a timer, which
// records only its changes.
func (s *Store) Set(cond bool, kind, instance, key, raiseMsg, clearMsg string, details map[string]string) {
	open := s.Open(kind, instance, key)
	switch {
	case cond && !open:
		s.Raise(kind, instance, key, raiseMsg, details)
	case !cond && open:
		s.Clear(kind, instance, key, clearMsg, "")
	}
}

// ClearGone clears the open alarms of kind whose (instance, key) keep
// rejects: what they were about is no longer configured.
func (s *Store) ClearGone(kind string, keep func(instance, key string) bool) {
	for _, a := range s.Alarms() {
		if a.Kind == kind && a.Cleared == nil && !keep(a.Instance, a.Key) {
			s.Clear(kind, a.Instance, a.Key, a.Key+": no longer configured", "")
		}
	}
}
