// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"log/slog"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/agentclient"
)

// event records portitor-config's own event in its firewall's journal,
// through its agent (POST /v1/events), so a firewall's events are in one
// place (dev/design-notifications.md). It doesn't wait: what can't be
// sent is logged. Only a portitor-config on a firewall has an agent.
func (s *Server) event(e agentapi.EventPost) {
	if !s.cfg.Local {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fw, err := s.localFirewall(ctx)
		if err == nil {
			var c *agentclient.Client
			if c, err = agentclient.New(s.cfg.AgentURL, fw.AgentToken, fw.AgentFingerprint); err == nil {
				err = c.PostEvent(ctx, e)
			}
		}
		if err != nil {
			slog.Warn("event not recorded", "kind", e.Kind, "message", e.Message, "err", err)
		}
	}()
}

// raise and clear are event for an alarm.
func (s *Server) raise(kind, key, msg string, details map[string]string) {
	s.event(agentapi.EventPost{Kind: kind, Key: key, Message: msg, Details: details, Action: "raise"})
}

func (s *Server) clear(kind, key, msg string) {
	s.event(agentapi.EventPost{Kind: kind, Key: key, Message: msg, Action: "clear"})
}

// eventCheck is how often portitor-config looks at its conditions.
const eventCheck = time.Minute

// runEventChecks sets portitor-config's alarms of conditions until ctx is
// done: the replica's copy, raised when not copied at two checks in a row.
func (s *Server) runEventChecks(ctx context.Context) {
	// behind starts true, so a first check that finds it copied clears an
	// alarm left open from before a restart.
	behind, raised := true, false
	t := time.NewTicker(eventCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.isReplica() {
			continue
		}
		st := s.replication(ctx)
		now := st != nil && !st.Replicated
		switch {
		case now && behind && !raised:
			s.raise("replica.not-copied", "", st.warning(), nil)
			raised = true
		case !now && (raised || behind):
			s.clear("replica.not-copied", "", "The cluster secondary has copied the configuration")
			raised = false
		}
		behind = now
	}
}
