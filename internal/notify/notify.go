// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package notify sends the Notification Center's events to people (phase 2
// of dev/design-notifications.md): the rules that pick the events of each
// target, the messages, the mail sender, and a dispatcher that batches a
// target's events into one message and retries what couldn't be sent.
// portitor-config feeds it from the firewalls' journals (web/notify.go).
package notify

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/abundo/portitor/internal/events"
)

// MailServer is an SMTP server email targets send through.
type MailServer struct {
	Name     string
	Server   string
	Port     int
	Security string // starttls, tls or none
	Username string
	Password string
	From     string
}

// Email is a target's mail: through MailServer, from From (the server's when
// empty), to To.
type Email struct {
	MailServer string
	From       string
	To         []string
}

// Target is where notifications go.
type Target struct {
	Name     string
	Enabled  bool
	Email    *Email
	Signal   *Signal
	Telegram *Telegram
}

// Rule picks events for targets.
type Rule struct {
	Name     string
	Enabled  bool
	Severity string   // the least
	Kinds    []string // empty: every kind
	VFs      []string // empty: every one; the host's name for the firewall's own
	Cleared  bool     // also an alarm gone
	Targets  []string
}

// Config is the configuration's notifications.
type Config struct {
	MailServers map[string]MailServer
	Targets     map[string]Target
	Rules       []Rule
	// Host is the firewall's host name, which rules name its own events by.
	Host string
}

// Item is an event of a firewall.
type Item struct {
	Firewall string
	Event    events.Event
}

// Route lists the enabled targets the rules send it to, in the order the
// rules name them. An acknowledgement is never sent, nor a target's own
// failure to it.
func (c *Config) Route(it Item) []string {
	e := it.Event
	if e.Action == events.ActionAck {
		return nil
	}
	vf := e.Instance
	if vf == "" {
		vf = c.Host
	}
	var out []string
	for _, r := range c.Rules {
		if !r.Enabled || (e.Action == events.ActionClear && !r.Cleared) {
			continue
		}
		// A clear is info; it goes where its raise went.
		if e.Action != events.ActionClear && events.SeverityRank(e.Severity) < events.SeverityRank(r.Severity) {
			continue
		}
		if len(r.Kinds) > 0 && !slices.Contains(r.Kinds, e.Kind) {
			continue
		}
		if len(r.VFs) > 0 && !slices.Contains(r.VFs, vf) {
			continue
		}
		for _, t := range r.Targets {
			tg, ok := c.Targets[t]
			if !ok || !tg.Enabled || slices.Contains(out, t) {
				continue
			}
			if e.Kind == "notify.failed" && e.Key == t {
				continue
			}
			out = append(out, t)
		}
	}
	return out
}

var actionWord = map[string]string{events.ActionRaise: "ALARM", events.ActionClear: "GONE"}

// line is one item as a line: "[fw1] ALARM warning link.down guest: ...".
func line(it Item) string {
	e := it.Event
	var b strings.Builder
	if it.Firewall != "" {
		b.WriteString("[" + it.Firewall + "] ")
	}
	if w := actionWord[e.Action]; w != "" {
		b.WriteString(w + " ")
	}
	b.WriteString(e.Severity + " " + e.Kind)
	if e.Instance != "" {
		b.WriteString(" (" + e.Instance + ")")
	}
	b.WriteString(": " + e.Message)
	return b.String()
}

// MaxItems is the most events one message lists; the rest are counted.
const MaxItems = 100

// Subject is a message's subject: the event itself when it is one, else
// how many, and the worst.
func Subject(items []Item) string {
	if len(items) == 1 {
		return truncate("Portitor: "+line(items[0]), 200)
	}
	worst := ""
	fws := map[string]bool{}
	for _, it := range items {
		if events.SeverityRank(it.Event.Severity) > events.SeverityRank(worst) || worst == "" {
			worst = it.Event.Severity
		}
		fws[it.Firewall] = true
	}
	names := make([]string, 0, len(fws))
	for f := range fws {
		if f != "" {
			names = append(names, f)
		}
	}
	sort.Strings(names)
	where := ""
	if len(names) > 0 {
		where = " on " + strings.Join(names, ", ")
	}
	return fmt.Sprintf("Portitor: %d events%s, the worst %s", len(items), where, worst)
}

// Body is a message's text: each event with its time, details under it.
func Body(items []Item) string {
	var b strings.Builder
	for i, it := range items {
		if i == MaxItems {
			fmt.Fprintf(&b, "\n... and %d more: see Notifications → Events.\n", len(items)-MaxItems)
			break
		}
		e := it.Event
		fmt.Fprintf(&b, "%s  %s\n", e.Time.Local().Format(time.DateTime), line(it))
		if e.Key != "" {
			fmt.Fprintf(&b, "    about: %s\n", e.Key)
		}
		if e.User != "" {
			fmt.Fprintf(&b, "    user: %s\n", e.User)
		}
		keys := make([]string, 0, len(e.Details))
		for k := range e.Details {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := truncate(e.Details[k], 4000)
			fmt.Fprintf(&b, "    %s: %s\n", k, strings.ReplaceAll(v, "\n", "\n      "))
		}
	}
	return b.String()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
