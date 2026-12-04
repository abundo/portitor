// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package events

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestKindsValid(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range Kinds {
		if seen[k.Name] {
			t.Errorf("kind %s twice", k.Name)
		}
		seen[k.Name] = true
		if !contains(Severities, k.Severity) || !contains(Modes, k.Mode) || k.Description == "" {
			t.Errorf("kind %+v", k)
		}
	}
}

func TestEncode(t *testing.T) {
	got := Encode(map[string]string{"B": "two\nlines", "A": "one"})
	want := append([]byte("A=one\nB\n"), 9, 0, 0, 0, 0, 0, 0, 0)
	want = append(want, "two\nlines\n"...)
	if !bytes.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestFieldsParse(t *testing.T) {
	e := Event{Kind: "acme.renew-failed", Severity: Error, Instance: "guest", Key: "www",
		Message: "renewal failed", Details: map[string]string{"error": "timeout"}, Action: ActionRaise}
	rec := map[string]any{"__CURSOR": "s=1", "__REALTIME_TIMESTAMP": "1700000000000000"}
	for k, v := range Fields(e) {
		rec[k] = v
	}
	line, _ := json.Marshal(rec)
	got, ok := Parse(line)
	if !ok {
		t.Fatal("not parsed")
	}
	e.ID, e.Time = "s=1", time.UnixMicro(1700000000000000)
	if g, _ := json.Marshal(got); string(g) != mustJSON(e) {
		t.Errorf("got %s\nwant %s", g, mustJSON(e))
	}
	if _, ok := Parse([]byte(`{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"x"}`)); ok {
		t.Error("another record parsed")
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestQuery(t *testing.T) {
	q := Query{Instances: []string{""}, MinSeverity: Warning, Text: "disk FULL"}
	if !q.Match(Event{Severity: Error, Message: "/var is full", Kind: "disk.full"}) {
		t.Error("not matched")
	}
	if q.Match(Event{Severity: Info, Message: "/var is full", Kind: "disk.full"}) {
		t.Error("info matched")
	}
	if q.Match(Event{Severity: Error, Instance: "guest", Message: "disk full"}) {
		t.Error("instance matched")
	}
	args := Query{Before: "c1", Kinds: []string{"a", "b"}}.Args()
	want := []string{"--output=json", "--no-pager", "SYSLOG_IDENTIFIER=portitor-event", "--reverse", "--cursor=c1", "PORTITOR_EVENT=a", "PORTITOR_EVENT=b"}
	if mustJSON(args) != mustJSON(want) {
		t.Errorf("%v", args)
	}
}

func TestAlarmModes(t *testing.T) {
	var sent []string
	s := NewMemory(func(f map[string]string) error { sent = append(sent, f[FieldAction]+" "+f[FieldSeverity]); return nil })
	clock := time.Unix(1000, 0)
	s.now = func() time.Time { clock = clock.Add(time.Second); return clock }

	// clear: closes on the clear; a clear of nothing open records nothing.
	s.Clear("link.down", "", "eth0", "", "")
	s.Raise("link.down", "", "eth0", "eth0 down", nil)
	s.Raise("link.down", "", "eth0", "eth0 down", nil)
	if a := s.Alarms(); len(a) != 1 || a[0].Count != 2 {
		t.Fatalf("%+v", a)
	}
	if s.Ack("link.down", "", "eth0", "anna") {
		t.Error("a clear alarm acknowledged")
	}
	s.Clear("link.down", "", "eth0", "eth0 up", "")
	if len(s.Alarms()) != 0 {
		t.Error("not closed")
	}

	// ack-and-clear: needs both, in either order; a raise after the
	// clear opens it anew.
	s.Raise("integrity.changed", "", "/etc/x", "changed", nil)
	s.Clear("integrity.changed", "", "/etc/x", "resolved", "")
	s.Raise("integrity.changed", "", "/etc/x", "changed again", nil)
	if a := s.Alarms(); len(a) != 1 || a[0].Cleared != nil || a[0].Count != 2 {
		t.Fatalf("%+v", a)
	}
	s.Ack("integrity.changed", "", "/etc/x", "anna")
	if a := s.Alarms(); len(a) != 1 || a[0].AckedBy != "anna" {
		t.Fatalf("%+v", a)
	}
	s.Clear("integrity.changed", "", "/etc/x", "resolved", "")
	if len(s.Alarms()) != 0 {
		t.Error("not closed")
	}

	// An override makes an alarm a plain event: no state, no clear sent.
	s.SetOverrides(map[string]Override{"link.down": {Mode: ModeNone, Severity: Critical}})
	s.Raise("link.down", "", "eth1", "eth1 down", nil)
	s.Clear("link.down", "", "eth1", "", "")
	if len(s.Alarms()) != 0 {
		t.Error("plain event kept")
	}
	want := []string{"raise warning", "raise warning", "clear info",
		"raise warning", "clear info", "raise warning", "ack warning", "clear info", " critical"}
	if mustJSON(sent) != mustJSON(want) {
		t.Errorf("sent %q", sent)
	}
}

func TestStoreFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alarms.json")
	s, err := Open(path, func(err error) { t.Error(err) })
	if err != nil {
		t.Fatal(err)
	}
	s.send = nil
	s.Raise("ha.failover", "", "", "took over", nil)
	again, err := Open(path, nil)
	if err != nil || !again.Open("ha.failover", "", "") {
		t.Fatalf("%v %+v", err, again.Alarms())
	}
}
