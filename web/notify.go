// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/events"
	"github.com/abundo/portitor/internal/notify"
	"github.com/labstack/echo/v5"
)

// Sending notifications (phase 2 of dev/design-notifications.md): this
// portitor-config follows each firewall's journal from its cursor
// (records' NotifyCursors), routes each event by the committed
// configuration's notifications rules, and sends the targets' batches. A
// replica sends nothing: its primary does.

func init() {
	registerAction("/notifications/target", "test", testTarget)
	registerListOperation("/notifications/target", "telegram-discover", telegramDiscover)
}

// notifyPoll is how often the journals are read.
const notifyPoll = 15 * time.Second

// notifyConfig is the tree's notifications.
func notifyConfig(t *datastore.Tree) *notify.Config {
	c := &notify.Config{MailServers: map[string]notify.MailServer{}, Targets: map[string]notify.Target{}, Host: hostName(t)}
	for _, m := range t.Root.ListAt("notifications/mail-server") {
		port, _ := strconv.Atoi(m.Leaf("port"))
		c.MailServers[m.Leaf("name")] = notify.MailServer{Name: m.Leaf("name"), Server: m.Leaf("server"), Port: port,
			Security: m.Leaf("security"), Username: m.Leaf("username"), Password: m.Leaf("password"), From: m.Leaf("from")}
	}
	for _, e := range t.Root.ListAt("notifications/target") {
		tg := notify.Target{Name: e.Leaf("name"), Enabled: e.Leaf("enabled") != "false"}
		if ms, to := e.LeafAt("email/mail-server"), e.LeafListAt("email/to"); ms != "" || len(to) > 0 {
			tg.Email = &notify.Email{MailServer: ms, From: e.LeafAt("email/from"), To: to}
		}
		if u, n, r := e.LeafAt("signal/url"), e.LeafAt("signal/number"), e.LeafListAt("signal/recipients"); u != "" || n != "" || len(r) > 0 {
			tg.Signal = &notify.Signal{URL: u, Number: n, Recipients: r}
		}
		if k, ch := e.LeafAt("telegram/bot-token"), e.LeafListAt("telegram/chats"); k != "" || len(ch) > 0 {
			tg.Telegram = &notify.Telegram{BotToken: k, Chats: ch}
		}
		c.Targets[tg.Name] = tg
	}
	for _, r := range t.Root.ListAt("notifications/rule") {
		sev := r.Leaf("severity")
		if sev == "" {
			sev = events.Warning
		}
		c.Rules = append(c.Rules, notify.Rule{Name: r.Leaf("name"), Enabled: r.Leaf("enabled") != "false", Severity: sev,
			Kinds: r.LeafListAt("kind"), VFs: r.LeafListAt("virtual-firewall"), Cleared: r.Leaf("cleared") != "false",
			Targets: r.LeafListAt("target")})
	}
	return c
}

// runNotify sends notifications until ctx is done.
func (s *Server) runNotify(ctx context.Context) {
	d := notify.NewDispatcher(notify.Send, func(target string, err error) {
		if err != nil {
			slog.Warn("notifications: sending failed", "target", target, "err", err)
			s.raise("notify.failed", target, "Notifications to "+target+" could not be sent: "+err.Error(), nil)
			return
		}
		s.clear("notify.failed", target, "Notifications to "+target+" are sent again")
	})
	t := time.NewTicker(notifyPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !s.cfg.Local || s.isReplica() {
			continue
		}
		cfg, err := s.runningNotifyConfig(ctx)
		if err != nil {
			continue
		}
		s.notifyRead(ctx, cfg, d)
		d.Flush(ctx, cfg)
	}
}

// runningNotifyConfig is what runs of the notifications.
func (s *Server) runningNotifyConfig(ctx context.Context) (*notify.Config, error) {
	t, err := s.tree()
	if err != nil {
		return nil, err
	}
	run, err := t.store.Running(ctx)
	if err != nil {
		return nil, err
	}
	return notifyConfig(run), nil
}

// notifyRead reads each firewall's events after its cursor and queues
// them for their targets. A firewall without a cursor starts at its newest
// event: nothing from before is sent.
func (s *Server) notifyRead(ctx context.Context, cfg *notify.Config, d *notify.Dispatcher) {
	cursors, err := s.rec.NotifyCursors()
	if err != nil {
		slog.Warn("notifications: the cursors", "err", err)
		return
	}
	fws, err := s.firewalls()
	if err != nil {
		return
	}
	next := maps.Clone(cursors)
	for _, fw := range fws {
		a, _, err := s.firewallAgent(fw.ID)
		if err != nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		cur := cursors[fw.Name]
		q := url.Values{"limit": {strconv.Itoa(events.MaxLimit)}}
		if cur == "" {
			q.Set("limit", "1")
		} else {
			q.Set("after", cur)
		}
		r, err := a.Events(cctx, q)
		cancel()
		if err != nil || len(r.Events) == 0 {
			continue
		}
		if cur == "" {
			next[fw.Name] = r.Events[0].ID
			continue
		}
		for _, e := range r.Events {
			it := notify.Item{Firewall: fw.Name, Event: e}
			if targets := cfg.Route(it); len(targets) > 0 {
				d.Add(it, targets)
			}
		}
		next[fw.Name] = r.Events[len(r.Events)-1].ID
	}
	if !maps.Equal(next, cursors) {
		if err := s.rec.SetNotifyCursors(next); err != nil {
			slog.Warn("notifications: saving the cursors", "err", err)
		}
	}
}

// testTarget is a target's test action: a test message now, through the
// mail server as the datastore asked has it (the candidate's, so a
// setting can be tried before it is committed).
// telegramDiscover answers the bot's name and the chats it has heard from
// (notify.TelegramDiscover), for the GUI's Telegram wizard: with the token
// given, or on a target the target's own. The token is never answered.
func telegramDiscover(s *Server, c *echo.Context, a *actionCtx) error {
	if !currentAccess(c).isAdmin() {
		return errJSON(c, http.StatusForbidden, "only a global admin may ask Telegram for a target")
	}
	var in struct {
		BotToken string `json:"bot-token"`
	}
	if err := json.Unmarshal(a.body, &in); err != nil {
		return errJSON(c, http.StatusBadRequest, "the body: "+err.Error())
	}
	token := strings.TrimSpace(in.BotToken)
	if token == "" && !a.list {
		token = a.entry.LeafAt("telegram/bot-token")
	}
	if token == "" {
		return errJSON(c, http.StatusBadRequest, "the bot token is needed")
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), time.Minute)
	defer cancel()
	bot, err := notify.TelegramDiscover(ctx, token)
	if err != nil {
		return errJSON(c, http.StatusBadGateway, err.Error())
	}
	chats := bot.Chats
	if chats == nil {
		chats = []notify.TelegramChat{}
	}
	return c.JSON(http.StatusOK, map[string]any{"username": bot.Username, "name": bot.Name, "chat": chats})
}

func testTarget(s *Server, c *echo.Context, a *actionCtx) error {
	if !currentAccess(c).isAdmin() {
		return errJSON(c, http.StatusForbidden, "only a global admin may test a notification target")
	}
	cfg := notifyConfig(a.tree)
	tg := cfg.Targets[a.entry.Leaf("name")]
	tg.Enabled = true
	ctx, cancel := context.WithTimeout(c.Request().Context(), time.Minute)
	defer cancel()
	item := notify.Item{Event: events.Event{Time: time.Now(), Kind: "gui.error", Severity: events.Info,
		Message: "A test of the notification target " + tg.Name + ", sent by " + currentUser(c).Username}}
	if err := notify.Send(ctx, cfg, tg, []notify.Item{item}); err != nil {
		return errJSON(c, http.StatusBadGateway, "the test failed: "+err.Error())
	}
	return c.JSON(http.StatusOK, map[string]any{"result": "sent"})
}
