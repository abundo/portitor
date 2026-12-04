// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package events

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SyslogIdentifier is the journal's SYSLOG_IDENTIFIER of every event.
const SyslogIdentifier = "portitor-event"

// The journal fields of an event besides MESSAGE and PRIORITY.
const (
	FieldKind     = "PORTITOR_EVENT"
	FieldSeverity = "PORTITOR_SEVERITY"
	FieldInstance = "PORTITOR_INSTANCE"
	FieldKey      = "PORTITOR_KEY"
	FieldAction   = "PORTITOR_ACTION"
	FieldUser     = "PORTITOR_USER"
	FieldDetails  = "PORTITOR_DETAILS" // JSON object
)

// JournalSocket is journald's native socket.
var JournalSocket = "/run/systemd/journal/socket"

// Fields are an event's journal fields.
func Fields(e Event) map[string]string {
	f := map[string]string{
		"SYSLOG_IDENTIFIER": SyslogIdentifier,
		"PRIORITY":          Priority(e.Severity),
		"MESSAGE":           e.Message,
		FieldKind:           e.Kind,
		FieldSeverity:       e.Severity,
	}
	for k, v := range map[string]string{FieldInstance: e.Instance, FieldKey: e.Key, FieldAction: e.Action, FieldUser: e.User} {
		if v != "" {
			f[k] = v
		}
	}
	if len(e.Details) > 0 {
		b, _ := json.Marshal(e.Details)
		f[FieldDetails] = string(b)
	}
	return f
}

// Encode is journald's native protocol for fields: KEY=value lines, and a
// value with a newline as KEY, newline, its length (64-bit little endian)
// and the bytes.
func Encode(fields map[string]string) []byte {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	for _, k := range keys {
		v := fields[k]
		if !strings.Contains(v, "\n") {
			b.WriteString(k + "=" + v + "\n")
			continue
		}
		b.WriteString(k + "\n")
		var n [8]byte
		binary.LittleEndian.PutUint64(n[:], uint64(len(v)))
		b.Write(n[:])
		b.WriteString(v)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// Send writes fields to the journal.
func Send(fields map[string]string) error {
	conn, err := net.Dial("unixgram", JournalSocket)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write(Encode(fields))
	return err
}

// Parse makes an event of a journal record (journalctl's JSON); ok is false
// for a record that is no event.
func Parse(line []byte) (e Event, ok bool) {
	var rec map[string]any
	if json.Unmarshal(line, &rec) != nil {
		return e, false
	}
	str := func(k string) string {
		switch v := rec[k].(type) {
		case string:
			return v
		case []any: // bytes, when not UTF-8
			b := make([]byte, 0, len(v))
			for _, x := range v {
				if f, ok := x.(float64); ok {
					b = append(b, byte(f))
				}
			}
			return strings.ToValidUTF8(string(b), "?")
		}
		return ""
	}
	if str("SYSLOG_IDENTIFIER") != SyslogIdentifier || str(FieldKind) == "" {
		return e, false
	}
	e = Event{
		ID: str("__CURSOR"), Kind: str(FieldKind), Severity: str(FieldSeverity),
		Instance: str(FieldInstance), Key: str(FieldKey), Message: str("MESSAGE"),
		Action: str(FieldAction), User: str(FieldUser),
	}
	if us, err := strconv.ParseInt(str("__REALTIME_TIMESTAMP"), 10, 64); err == nil {
		e.Time = time.UnixMicro(us)
	}
	if d := str(FieldDetails); d != "" {
		_ = json.Unmarshal([]byte(d), &e.Details)
	}
	return e, true
}

// Query selects events.
type Query struct {
	After  string // cursor: the events after it, oldest first
	Before string // cursor: the events before it, newest first
	// Neither: the newest, newest first.
	Kinds       []string
	Instances   []string // "" names the firewall itself
	MinSeverity string
	Since       time.Time
	Until       time.Time
	Text        string // every word, in the message, kind, instance or key
	Limit       int
}

// Args are journalctl's arguments for q (the matches it can do; Match does
// the rest).
func (q Query) Args() []string {
	args := []string{"--output=json", "--no-pager", "SYSLOG_IDENTIFIER=" + SyslogIdentifier}
	switch {
	case q.After != "":
		args = append(args, "--after-cursor="+q.After)
	case q.Before != "":
		args = append(args, "--reverse", "--cursor="+q.Before)
	default:
		args = append(args, "--reverse")
	}
	if !q.Since.IsZero() {
		args = append(args, "--since=@"+strconv.FormatInt(q.Since.Unix(), 10))
	}
	if !q.Until.IsZero() {
		args = append(args, "--until=@"+strconv.FormatInt(q.Until.Unix(), 10))
	}
	// Matches of one field are ORed, of different fields ANDed; the
	// firewall's own events have no instance field, which journalctl
	// can't match, so instances are matched in Go.
	for _, k := range q.Kinds {
		args = append(args, FieldKind+"="+k)
	}
	return args
}

// Match: e is selected by the parts of q journalctl doesn't do.
func (q Query) Match(e Event) bool {
	if q.Before != "" && e.ID == q.Before {
		return false
	}
	if q.MinSeverity != "" && SeverityRank(e.Severity) < SeverityRank(q.MinSeverity) {
		return false
	}
	if len(q.Instances) > 0 && !contains(q.Instances, e.Instance) {
		return false
	}
	if q.Text != "" {
		hay := strings.ToLower(strings.Join([]string{e.Message, e.Kind, e.Instance, e.Key, e.User}, " "))
		for _, w := range strings.Fields(strings.ToLower(q.Text)) {
			if !strings.Contains(hay, w) {
				return false
			}
		}
	}
	return true
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// MaxLimit bounds a query's events.
const MaxLimit = 1000

// Read runs journalctl for q and returns up to q.Limit events.
func Read(ctx context.Context, q Query) ([]Event, error) {
	limit := q.Limit
	if limit <= 0 || limit > MaxLimit {
		limit = MaxLimit
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", q.Args()...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	evs := []Event{}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		if e, ok := Parse(sc.Bytes()); ok && q.Match(e) {
			evs = append(evs, e)
			if len(evs) == limit {
				break
			}
		}
	}
	if len(evs) == limit {
		cancel() // the rest is not wanted
		_ = cmd.Wait()
		return evs, nil
	}
	if err = cmd.Wait(); err == nil {
		return evs, nil
	}
	// journalctl exits 1 for a cursor or match with nothing after it on
	// some versions: no events is no error then.
	if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 && len(evs) == 0 && stderr.Len() == 0 {
		return evs, nil
	}
	if len(evs) > 0 {
		return evs, nil
	}
	return nil, fmt.Errorf("journalctl: %v: %s", err, strings.TrimSpace(stderr.String()))
}
