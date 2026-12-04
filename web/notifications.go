// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/events"
	"github.com/abundo/portitor/models"
	"github.com/labstack/echo/v5"
)

// The Notification Center's API (dev/design-notifications.md): the open
// alarms of every firewall, one firewall's events, acknowledge and clear,
// and the GUI's errors. A tenant sees the events of the virtual firewalls
// they read and none of the firewall's own (instance "").

func init() {
	registerAction("/system/firewall", "acknowledge-alarm", alarmActionOf("ack"))
	registerAction("/system/firewall", "clear-alarm", alarmActionOf("clear"))
}

// alarmActionOf is the firewall's acknowledge-alarm or clear-alarm action:
// the API's POST /api/alarms/<op> for the firewall's alarm.
func alarmActionOf(op string) func(*Server, *echo.Context, *actionCtx) error {
	return func(s *Server, c *echo.Context, a *actionCtx) error {
		var in alarmRequest
		if err := json.Unmarshal(a.body, &in); err != nil {
			return errJSON(c, http.StatusBadRequest, err.Error())
		}
		in.Firewall = a.entry.Leaf("name")
		r, err := s.alarmAction(c, op, in)
		if r == nil {
			return err
		}
		return c.JSON(http.StatusOK, map[string]any{"alarms": len(r.Alarms)})
	}
}

func (s *Server) registerNotifications(g *echo.Group) {
	g.GET("/alarms", s.handleAlarms)
	g.GET("/events", s.handleEvents)
	g.GET("/events/kinds", s.handleEventKinds)
	g.POST("/alarms/ack", s.handleAlarmAction("ack"))
	g.POST("/alarms/clear", s.handleAlarmAction("clear"))
	g.POST("/events/gui-error", s.handleGUIError)
}

// eventVisible: names (nil: everything) lets the user see an event of
// instance.
func eventVisible(names map[string]bool, instance string) bool {
	return names == nil || instance != "" && names[instance]
}

// alarmsAnswer is the firewalls' open alarms; Errors name those whose
// agent didn't answer.
type alarmsAnswer struct {
	Alarms []agentapi.Alarm `json:"alarms"`
	Errors []string         `json:"errors,omitempty"`
}

// alarmsOfAll asks every firewall's agent for its open alarms, worst and
// newest first, filtered for names (nil: all).
func (s *Server) alarmsOfAll(ctx context.Context, names map[string]bool) (*alarmsAnswer, error) {
	fws, err := s.firewalls()
	if err != nil {
		return nil, err
	}
	out := &alarmsAnswer{Alarms: []agentapi.Alarm{}}
	for _, fw := range fws {
		a, _, err := s.firewallAgent(fw.ID)
		var r *agentapi.AlarmsResponse
		if err == nil {
			r, err = a.Alarms(ctx)
		}
		if err != nil {
			out.Errors = append(out.Errors, fw.Name+": "+err.Error())
			continue
		}
		for _, al := range r.Alarms {
			if eventVisible(names, al.Instance) {
				al.Firewall = fw.Name
				out.Alarms = append(out.Alarms, al)
			}
		}
	}
	all := events.Alarms{}
	for _, al := range out.Alarms {
		all[al.Firewall+"\x00"+events.AlarmKey(al.Kind, al.Instance, al.Key)] = al
	}
	out.Alarms = all.Sorted()
	return out, nil
}

// handleAlarms is GET /api/alarms.
func (s *Server) handleAlarms(c *echo.Context) error {
	names, err := s.readableInstanceNames(c)
	if err != nil {
		return err
	}
	r, err := s.alarmsOfAll(c.Request().Context(), names)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, r)
}

// handleEvents is GET /api/events: one firewall's (?firewall_id=, the
// first by default), with the agent's query (after, before, kind,
// instance, severity, since, until, q, limit).
func (s *Server) handleEvents(c *echo.Context) error {
	names, err := s.readableInstanceNames(c)
	if err != nil {
		return err
	}
	a, err := s.firewallFromRequest(c)
	if err != nil {
		return agentError(c, err)
	}
	q := url.Values{}
	for k, v := range c.Request().URL.Query() {
		switch k {
		case "after", "before", "kind", "instance", "severity", "since", "until", "q", "limit":
			q[k] = v
		}
	}
	r, err := a.Events(c.Request().Context(), q)
	if err != nil {
		return agentError(c, err)
	}
	r.Events = slices.DeleteFunc(r.Events, func(e agentapi.Event) bool { return !eventVisible(names, e.Instance) })
	return c.JSON(http.StatusOK, r)
}

// eventKind is a kind as the GUI lists it, with the configured overrides.
type eventKind struct {
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Mode        string `json:"mode"`
	Instance    bool   `json:"instance"`
	Description string `json:"description"`
	// DefaultSeverity and DefaultMode are the kind's own.
	DefaultSeverity string `json:"default_severity"`
	DefaultMode     string `json:"default_mode"`
}

// handleEventKinds is GET /api/events/kinds: every kind, as the candidate
// configures it.
func (s *Server) handleEventKinds(c *echo.Context) error {
	o := map[string]events.Override{}
	if t, err := s.tree(); err == nil {
		if cand, err := t.store.Candidate(c.Request().Context()); err == nil {
			for _, e := range cand.Root.ListAt("notifications/event") {
				o[e.Leaf("kind")] = events.Override{Severity: e.Leaf("severity"), Mode: e.Leaf("alarm")}
			}
		}
	}
	out := []eventKind{}
	for _, k := range events.Kinds {
		e := k.Effective(o)
		out = append(out, eventKind{Name: k.Name, Severity: e.Severity, Mode: e.Mode, Instance: k.Instance,
			Description: k.Description, DefaultSeverity: k.Severity, DefaultMode: k.Mode})
	}
	return c.JSON(http.StatusOK, map[string]any{"kinds": out, "severities": events.Severities, "modes": events.Modes})
}

// alarmRequest names an alarm on a firewall.
type alarmRequest struct {
	Firewall string `json:"firewall"`
	Kind     string `json:"kind"`
	Instance string `json:"instance"`
	Key      string `json:"key"`
}

// handleAlarmAction is POST /api/alarms/ack and /api/alarms/clear: a
// global admin's for any alarm, an instance admin's for their virtual
// firewalls'.
func (s *Server) handleAlarmAction(op string) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var req alarmRequest
		if err := c.Bind(&req); err != nil {
			return errJSON(c, http.StatusBadRequest, err.Error())
		}
		r, err := s.alarmAction(c, op, req)
		if r == nil {
			return err
		}
		return c.JSON(http.StatusOK, r)
	}
}

// alarmAction acknowledges or clears the alarm and answers the alarms the
// user sees; nil when it has answered an error (returned).
func (s *Server) alarmAction(c *echo.Context, op string, req alarmRequest) (*alarmsAnswer, error) {
	acc := currentAccess(c)
	if !acc.isAdmin() && (req.Instance == "" || !acc.writableNames()[req.Instance]) {
		return nil, errJSON(c, http.StatusForbidden, "only an admin of the alarm's virtual firewall may "+op+" it")
	}
	fws, err := s.firewalls()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(fws, func(f models.Firewall) bool { return f.Name == req.Firewall })
	if i < 0 {
		return nil, errJSON(c, http.StatusNotFound, "no firewall "+req.Firewall)
	}
	a, _, err := s.firewallAgent(fws[i].ID)
	if err != nil {
		return nil, agentError(c, err)
	}
	if _, err := a.AlarmAction(c.Request().Context(), op, agentapi.AlarmAction{Kind: req.Kind,
		Instance: req.Instance, Key: req.Key, User: currentUser(c).Username}); err != nil {
		return nil, agentError(c, err)
	}
	names, err := s.readableInstanceNames(c)
	if err != nil {
		return nil, err
	}
	return s.alarmsOfAll(c.Request().Context(), names)
}

// handleGUIError is POST /api/events/gui-error: an error the GUI showed,
// recorded as a gui.error event (N6). Any user may; the message is cut
// short and the instance must be one they read.
func (s *Server) handleGUIError(c *echo.Context) error {
	var req struct {
		Message  string `json:"message"`
		Instance string `json:"instance"`
		Page     string `json:"page"`
	}
	if err := c.Bind(&req); err != nil {
		return errJSON(c, http.StatusBadRequest, err.Error())
	}
	msg := strings.ToValidUTF8(strings.TrimSpace(req.Message), "?")
	if msg == "" {
		return errJSON(c, http.StatusBadRequest, "no message")
	}
	if len(msg) > 1000 {
		msg = msg[:1000] + "..."
	}
	names, err := s.readableInstanceNames(c)
	if err != nil {
		return err
	}
	inst := req.Instance
	if names != nil && !names[inst] {
		inst = ""
	}
	if inst != "" {
		if t, err := s.tree(); err == nil {
			if cand, err := t.store.Candidate(c.Request().Context()); err == nil && isHostName(cand, inst) {
				inst = ""
			}
		}
	}
	user := currentUser(c).Username
	d := map[string]string{}
	if p := req.Page; p != "" && len(p) < 200 {
		d["page"] = p
	}
	s.event(agentapi.EventPost{Kind: "gui.error", Instance: inst, User: user, Message: user + ": " + msg, Details: d})
	return c.NoContent(http.StatusNoContent)
}
