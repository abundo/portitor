// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abundo/portitor/internal/events"
)

func cfg() *Config {
	return &Config{
		Host: "fw",
		Targets: map[string]Target{
			"ops":    {Name: "ops", Enabled: true, Email: &Email{MailServer: "relay", To: []string{"ops@example.org"}}},
			"oncall": {Name: "oncall", Enabled: true, Email: &Email{MailServer: "relay", To: []string{"oncall@example.org"}}},
			"off":    {Name: "off", Enabled: false},
		},
		Rules: []Rule{
			{Name: "all", Enabled: true, Severity: events.Warning, Cleared: true, Targets: []string{"ops", "off"}},
			{Name: "critical", Enabled: true, Severity: events.Critical, Targets: []string{"oncall", "ops"}},
			{Name: "guest", Enabled: true, Severity: events.Info, VFs: []string{"guest"}, Kinds: []string{"link.down"}, Targets: []string{"oncall"}},
			{Name: "disabled", Enabled: false, Severity: events.Info, Targets: []string{"oncall"}},
		},
	}
}

func TestRoute(t *testing.T) {
	c := cfg()
	for _, tc := range []struct {
		e    events.Event
		want string
	}{
		{events.Event{Kind: "disk.full", Severity: events.Error, Action: events.ActionRaise}, "ops"},
		{events.Event{Kind: "ha.failover", Severity: events.Critical, Action: events.ActionRaise}, "ops,oncall"},
		{events.Event{Kind: "login.locked", Severity: events.Info}, ""},
		{events.Event{Kind: "link.down", Severity: events.Info, Instance: "guest", Action: events.ActionRaise}, "oncall"},
		// A clear goes where cleared is on, whatever its severity.
		{events.Event{Kind: "disk.full", Severity: events.Info, Action: events.ActionClear}, "ops"},
		{events.Event{Kind: "ha.failover", Severity: events.Critical, Action: events.ActionAck}, ""},
		// A target's own failure isn't sent to it.
		{events.Event{Kind: "notify.failed", Severity: events.Critical, Key: "ops", Action: events.ActionRaise}, "oncall"},
	} {
		if got := strings.Join(c.Route(Item{Event: tc.e}), ","); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.e, got, tc.want)
		}
	}
}

func TestMessage(t *testing.T) {
	items := []Item{
		{Firewall: "fw1", Event: events.Event{Kind: "link.down", Severity: events.Warning, Instance: "guest", Action: events.ActionRaise, Message: "Interface eth2 has no carrier", Key: "eth2"}},
		{Firewall: "fw2", Event: events.Event{Kind: "ha.failover", Severity: events.Critical, Message: "took over", Details: map[string]string{"term": "4"}}},
	}
	if s := Subject(items); s != "Portitor: 2 events on fw1, fw2, the worst critical" {
		t.Errorf("subject %q", s)
	}
	if s := Subject(items[:1]); s != "Portitor: [fw1] ALARM warning link.down (guest): Interface eth2 has no carrier" {
		t.Errorf("subject %q", s)
	}
	b := Body(items)
	if !strings.Contains(b, "about: eth2") || !strings.Contains(b, "term: 4") {
		t.Errorf("body %q", b)
	}
	m, err := Message("fw@example.org", []string{"a@example.org"}, "Ünïcode\r\nBcc: x@evil", "line\n.dot", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(m), "\r\nBcc:") || !strings.Contains(string(m), "=?utf-8?q?") {
		t.Errorf("message %q", m)
	}
	if _, err := Message("not an address", []string{"a@example.org"}, "", "", time.Now()); err == nil {
		t.Error("bad sender taken")
	}
}

func TestDispatcher(t *testing.T) {
	c := cfg()
	clock := time.Unix(1000, 0)
	var sent []string
	fail := true
	var results []string
	d := NewDispatcher(func(_ context.Context, _ *Config, tg Target, items []Item) error {
		if fail {
			return errors.New("down")
		}
		sent = append(sent, tg.Name+":"+strconv.Itoa(len(items)))
		return nil
	}, func(target string, err error) { results = append(results, target+":"+strconv.FormatBool(err == nil)) })
	d.now = func() time.Time { return clock }
	it := Item{Event: events.Event{Kind: "disk.full"}}
	d.Add(it, []string{"ops"})
	d.Add(it, []string{"ops"})
	d.Flush(context.Background(), c)
	if len(sent)+len(results) != 0 {
		t.Fatal("sent before the batch's wait")
	}
	clock = clock.Add(BatchWait)
	d.Flush(context.Background(), c) // fails: kept, retried after a wait
	if d.Pending("ops") != 2 || strings.Join(results, ",") != "ops:false" {
		t.Fatalf("pending %d, results %v", d.Pending("ops"), results)
	}
	fail = false
	clock = clock.Add(BatchWait / 2)
	d.Flush(context.Background(), c) // the first retry waits BatchWait
	if len(sent) != 0 {
		t.Fatal("retried too soon")
	}
	clock = clock.Add(BatchWait / 2)
	d.Add(it, []string{"ops"})
	d.Flush(context.Background(), c)
	if strings.Join(sent, ",") != "ops:3" || strings.Join(results, ",") != "ops:false,ops:true" {
		t.Errorf("sent %v, results %v", sent, results)
	}
	// A target gone from the configuration drops its queue.
	d.Add(it, []string{"gone"})
	d.Flush(context.Background(), c)
	if d.Pending("gone") != 0 {
		t.Error("kept a queue of no target")
	}
}

// A fake SMTP server takes one message, unencrypted (security none).
func TestSendMail(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
		say("220 fake")
		var data strings.Builder
		inData := false
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if l == ".\r\n" {
					inData = false
					say("250 ok")
					continue
				}
				data.WriteString(l)
				continue
			}
			switch cmd := strings.ToUpper(strings.Fields(l)[0]); cmd {
			case "EHLO", "HELO":
				say("250 fake")
			case "DATA":
				inData = true
				say("354 go")
			case "QUIT":
				say("221 bye")
				got <- data.String()
				return
			default:
				say("250 ok")
			}
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	ms := MailServer{Server: "127.0.0.1", Port: port, Security: "none", From: "fw@example.org"}
	if err := SendMail(context.Background(), ms, []string{"ops@example.org"}, "hello", "body\n.dot"); err != nil {
		t.Fatal(err)
	}
	if m := <-got; !strings.Contains(m, "Subject: hello") || !strings.Contains(m, "\r\n..dot\r\n") {
		t.Errorf("message %q", m)
	}
}
