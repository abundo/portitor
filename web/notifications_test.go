// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/notify"
	"github.com/abundo/portitor/models"
)

type alarmsAgent struct {
	agentAPI
	alarms []agentapi.Alarm
	acked  []agentapi.AlarmAction
}

func (a *alarmsAgent) Alarms(context.Context) (*agentapi.AlarmsResponse, error) {
	return &agentapi.AlarmsResponse{Alarms: a.alarms}, nil
}

func (a *alarmsAgent) Events(context.Context, url.Values) (*agentapi.EventsResponse, error) {
	return &agentapi.EventsResponse{Events: []agentapi.Event{
		{ID: "1", Kind: "disk.full", Message: "/ full"}, {ID: "2", Kind: "link.down", Instance: "a"}, {ID: "3", Kind: "link.down", Instance: "b"}}}, nil
}

func (a *alarmsAgent) AlarmAction(_ context.Context, op string, r agentapi.AlarmAction) (*agentapi.AlarmsResponse, error) {
	a.acked = append(a.acked, r)
	return &agentapi.AlarmsResponse{Alarms: a.alarms}, nil
}

// A tenant sees and acknowledges their virtual firewalls' alarms alone.
func TestNotificationsTenancy(t *testing.T) {
	env := newEnv(t)
	fake := &alarmsAgent{agentAPI: &neighboursAgent{}, alarms: []agentapi.Alarm{
		{Kind: "disk.full", Key: "/", Severity: "error", Mode: "clear"},
		{Kind: "link.down", Instance: "a", Key: "eth2", Severity: "warning", Mode: "clear"},
		{Kind: "acme.renew-failed", Instance: "b", Key: "www", Severity: "error", Mode: "clear"},
	}}
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
	env.host("main")
	env.vf("a")
	env.vf("b")
	fw := env.firstFirewall().Name
	if got := len(env.alarms()); got != 3 {
		t.Errorf("admin sees %d alarms", got)
	}
	tina := env.create("/api/users", map[string]string{"username": "tina", "password": "a long password", "role": "none"})
	if rec := env.do("PUT", fmt.Sprintf("/api/roles/%d", env.roles()["vf-a"].ID), map[string]any{
		"members": []map[string]any{{"user_id": tina, "level": "admin"}},
	}); rec.Code != http.StatusOK {
		t.Fatalf("role: %d %s", rec.Code, rec.Body)
	}
	env.commit()
	env.login("tina", "a long password")
	if al := env.alarms(); len(al) != 1 || al[0].Instance != "a" || al[0].Firewall != fw {
		t.Errorf("tina sees %+v", al)
	}
	var evs agentapi.EventsResponse
	_ = json.Unmarshal(env.do("GET", "/api/events", nil).Body.Bytes(), &evs)
	if len(evs.Events) != 1 || evs.Events[0].ID != "2" {
		t.Errorf("tina's events %+v", evs.Events)
	}
	for _, tc := range []struct {
		inst string
		want int
	}{{"a", http.StatusOK}, {"b", http.StatusForbidden}, {"", http.StatusForbidden}} {
		rec := env.do("POST", "/api/alarms/clear", map[string]any{"firewall": fw, "kind": "link.down", "instance": tc.inst, "key": "eth2"})
		if rec.Code != tc.want {
			t.Errorf("clear of %q: %d %s", tc.inst, rec.Code, rec.Body)
		}
	}
	if len(fake.acked) != 1 || fake.acked[0].User != "tina" {
		t.Errorf("sent %+v", fake.acked)
	}
	if rec := env.do("POST", "/api/events/gui-error", map[string]any{"message": "oops"}); rec.Code != http.StatusNoContent {
		t.Errorf("gui error: %d %s", rec.Code, rec.Body)
	}
}

func (env *testEnv) alarms() []agentapi.Alarm {
	env.t.Helper()
	var r alarmsAnswer
	rec := env.do("GET", "/api/alarms", nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		env.t.Fatalf("alarms: %v %s", err, rec.Body)
	}
	return r.Alarms
}

// eventsAgent answers the events after a cursor from its list.
type eventsAgent struct {
	agentAPI
	evs []agentapi.Event
}

func (a *eventsAgent) Events(_ context.Context, q url.Values) (*agentapi.EventsResponse, error) {
	after := q.Get("after")
	if after == "" {
		return &agentapi.EventsResponse{Events: []agentapi.Event{a.evs[len(a.evs)-1]}}, nil
	}
	for i, e := range a.evs {
		if e.ID == after {
			return &agentapi.EventsResponse{Events: a.evs[i+1:]}, nil
		}
	}
	return &agentapi.EventsResponse{}, nil
}

// The notifications' configuration, its checks, and the events read from a
// firewall's cursor into the targets' queues.
func TestNotifyConfig(t *testing.T) {
	env := newEnv(t)
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return &neighboursAgent{}, nil }
	env.host("fw")
	env.post("notifications/mail-server", map[string]any{"name": "relay", "server": "smtp.example.org",
		"from": "fw@example.org", "username": "fw", "password": "s3cret"})
	env.post("notifications/target", map[string]any{"name": "ops", "email": map[string]any{"mail-server": "relay", "to": []string{"ops@example.org"}}})
	if rec := env.do("POST", "/api/config/candidate/notifications/rule", map[string]any{"name": "none"}); rec.Code != http.StatusBadRequest {
		t.Errorf("a rule without a target: %d %s", rec.Code, rec.Body)
	}
	for _, bad := range []map[string]any{
		{"name": "sig", "signal": map[string]any{"url": "http://10.0.0.5:8080", "number": "0701234567", "recipients": []string{"+46709876543"}}},
		{"name": "sig", "signal": map[string]any{"url": "http://10.0.0.5:8080", "number": "+46701234567"}},
		{"name": "sig", "email": map[string]any{"mail-server": "relay", "to": []string{"a@example.org"}},
			"signal": map[string]any{"url": "http://10.0.0.5:8080", "number": "+46701234567", "recipients": []string{"+46709876543"}}},
	} {
		if rec := env.do("POST", "/api/config/candidate/notifications/target", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("signal target %v: %d %s", bad, rec.Code, rec.Body)
		}
	}
	env.post("notifications/target", map[string]any{"name": "sig", "signal": map[string]any{"url": "http://10.0.0.5:8080",
		"number": "+46701234567", "recipients": []string{"+46709876543", "group.YWJj"}}})
	// Switched, as the GUI does: a PUT without the other container.
	if rec := env.do("PUT", "/api/config/candidate/notifications/target=sw", map[string]any{"name": "sw",
		"email": map[string]any{"mail-server": "relay", "to": []string{"a@example.org"}}}); rec.Code/100 != 2 {
		t.Fatalf("new target sw: %d %s", rec.Code, rec.Body)
	}
	if rec := env.do("PUT", "/api/config/candidate/notifications/target=sw", map[string]any{"name": "sw",
		"signal": map[string]any{"url": "http://10.0.0.5:8080", "number": "+46701234567", "recipients": []string{"+46709876543"}}}); rec.Code/100 != 2 {
		t.Errorf("target sw to signal: %d %s", rec.Code, rec.Body)
	}
	if rec := env.do("DELETE", "/api/config/candidate/notifications/target=sw", nil); rec.Code/100 != 2 {
		t.Errorf("delete sw: %d %s", rec.Code, rec.Body)
	}
	const tok = "123456:ABCdefGHIjklMNOpqrSTUvwxYZ_0123456"
	for _, bad := range []map[string]any{
		{"name": "tg", "telegram": map[string]any{"bot-token": "nope", "chats": []string{"12345"}}},
		{"name": "tg", "telegram": map[string]any{"bot-token": tok}},
		{"name": "tg", "telegram": map[string]any{"bot-token": tok, "chats": []string{"ops"}}},
		{"name": "tg", "telegram": map[string]any{"bot-token": tok, "chats": []string{"12345"}},
			"signal": map[string]any{"url": "http://10.0.0.5:8080", "number": "+46701234567", "recipients": []string{"+46709876543"}}},
	} {
		if rec := env.do("POST", "/api/config/candidate/notifications/target", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("telegram target %v: %d %s", bad, rec.Code, rec.Body)
		}
	}
	env.post("notifications/target", map[string]any{"name": "tg", "telegram": map[string]any{"bot-token": tok, "chats": []string{"-1001234567890", "@ops_channel"}}})
	// A PUT without the token keeps it.
	if rec := env.do("PUT", "/api/config/candidate/notifications/target=tg", map[string]any{"name": "tg",
		"telegram": map[string]any{"chats": []string{"12345"}}}); rec.Code/100 != 2 {
		t.Errorf("target tg without its token: %d %s", rec.Code, rec.Body)
	}
	var tgs []map[string]any
	env.read("candidate", "notifications/target", &tgs)
	for _, x := range tgs {
		if x["name"] == "tg" && strings.Contains(fmt.Sprint(x), tok) {
			t.Errorf("the bot token read back: %v", x)
		}
	}
	env.post("notifications/rule", map[string]any{"name": "warn", "target": []string{"ops"}})
	var ms []map[string]any
	env.read("candidate", "notifications/mail-server", &ms)
	if len(ms) != 1 || ms[0]["password"] != nil {
		t.Errorf("mail server read back %+v", ms)
	}
	env.commit()

	cfg, err := env.srv.runningNotifyConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m := cfg.MailServers["relay"]; m.Password != "s3cret" || cfg.Targets["ops"].Email == nil || len(cfg.Rules) != 1 || cfg.Rules[0].Severity != "warning" {
		t.Fatalf("config %+v %+v", cfg, m)
	}
	if sg := cfg.Targets["sig"].Signal; sg == nil || sg.Number != "+46701234567" || len(sg.Recipients) != 2 || cfg.Targets["sig"].Email != nil {
		t.Errorf("signal target %+v", cfg.Targets["sig"])
	}
	if tg := cfg.Targets["tg"].Telegram; tg == nil || tg.BotToken != tok || len(tg.Chats) != 1 {
		t.Errorf("telegram target %+v", cfg.Targets["tg"])
	}
	fake := &eventsAgent{evs: []agentapi.Event{
		{ID: "1", Kind: "disk.full", Severity: "error", Action: "raise"},
		{ID: "2", Kind: "login.locked", Severity: "info"},
		{ID: "3", Kind: "link.down", Severity: "warning", Action: "raise"},
	}}
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return fake, nil }
	d := notify.NewDispatcher(nil, nil)
	env.srv.notifyRead(context.Background(), cfg, d) // no cursor: starts at the newest
	if d.Pending("ops") != 0 {
		t.Fatal("sent what came before")
	}
	fake.evs = append(fake.evs, agentapi.Event{ID: "4", Kind: "ha.failover", Severity: "critical", Action: "raise"},
		agentapi.Event{ID: "5", Kind: "login.locked", Severity: "info"})
	env.srv.notifyRead(context.Background(), cfg, d)
	if d.Pending("ops") != 1 {
		t.Errorf("queued %d", d.Pending("ops"))
	}
	if c, _ := env.srv.rec.NotifyCursors(); c[env.firstFirewall().Name] != "5" {
		t.Errorf("cursors %v", c)
	}
}

// TestTelegramDiscoverAction: the operation runs on the whole list (a
// target not saved yet), which an entry's operation (test) refuses.
func TestTelegramDiscoverAction(t *testing.T) {
	env := newEnv(t)
	const list = "/api/config/candidate/notifications/target"
	if rec := env.do("POST", list+"?action=telegram-discover", map[string]any{}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "token is needed") {
		t.Errorf("no token: %d %s", rec.Code, rec.Body)
	}
	if rec := env.do("POST", list+"?action=telegram-discover", map[string]any{"bot-token": "nope"}); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "not a bot token") {
		t.Errorf("bad token: %d %s", rec.Code, rec.Body)
	}
	if rec := env.do("POST", list+"?action=test", map[string]any{}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "runs on an entry") {
		t.Errorf("test on the list: %d %s", rec.Code, rec.Body)
	}
}
