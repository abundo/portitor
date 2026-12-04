// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/models"
	"github.com/labstack/echo/v5"
)

// The agents' integrity checks of the files they wrote (Settings'
// integrity-* leaves, dev/design-integrity.md): every firewall's findings,
// for those who read everything (paths and diffs show the configuration;
// a file with a secret has no diff), and the firewall's reapply and
// acknowledge actions.

func init() {
	registerAction("/system/firewall", "reapply", reapplyFiles)
	registerAction("/system/firewall", "acknowledge", acknowledgeFinding)
}

// firewallIntegrity is one firewall's checks; Error when its agent didn't
// answer.
type firewallIntegrity struct {
	Firewall string `json:"firewall"`
	Error    string `json:"error,omitempty"`
	*agentapi.IntegrityResponse
}

// integrityOfAll asks every firewall's agent.
func (s *Server) integrityOfAll(ctx context.Context) ([]firewallIntegrity, error) {
	fws, err := s.firewalls()
	if err != nil {
		return nil, err
	}
	out := []firewallIntegrity{}
	for _, fw := range fws {
		fi := firewallIntegrity{Firewall: fw.Name}
		a, _, err := s.firewallAgent(fw.ID)
		if err == nil {
			fi.IntegrityResponse, err = a.Integrity(ctx)
		}
		if err != nil {
			fi.Error, fi.IntegrityResponse = err.Error(), nil
		}
		out = append(out, fi)
	}
	return out, nil
}

// handleAgentIntegrity is GET /api/agent/integrity.
func (s *Server) handleAgentIntegrity(c *echo.Context) error {
	all, err := s.integrityOfAll(c.Request().Context())
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"firewalls": all})
}

// firewallAgentOf is the agent of the action's firewall.
func (s *Server) firewallAgentOf(c *echo.Context, a *actionCtx) (agentAPI, error) {
	name := a.entry.Leaf("name")
	fws, err := s.firewalls()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(fws, func(f models.Firewall) bool { return f.Name == name })
	if i < 0 {
		return nil, errJSON(c, http.StatusNotFound, "no firewall "+name+" has been committed")
	}
	ag, _, err := s.firewallAgent(fws[i].ID)
	if err != nil {
		return nil, agentError(c, err)
	}
	return ag, nil
}

// acknowledgeFinding is the firewall's acknowledge action: a packaged
// file's change, Portitor's files or the packages accepted as intended.
func acknowledgeFinding(s *Server, c *echo.Context, a *actionCtx) error {
	if !currentAccess(c).isAdmin() {
		return errJSON(c, http.StatusForbidden, "only a global admin may acknowledge an integrity finding")
	}
	var in struct {
		Path    string `json:"path"`
		Comment string `json:"comment"`
	}
	if err := json.Unmarshal(a.body, &in); err != nil {
		return errJSON(c, http.StatusBadRequest, err.Error())
	}
	ag, err := s.firewallAgentOf(c, a)
	if ag == nil {
		return err
	}
	user := "?"
	if u := currentUser(c); u != nil {
		user = u.Username
	}
	st, err := ag.AcknowledgeIntegrity(c.Request().Context(), agentapi.IntegrityAcknowledge{Path: in.Path, User: user, Comment: in.Comment})
	if err != nil {
		return agentError(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"findings": len(st.Findings)})
}

// reapplyFiles is the firewall's reapply action: its agent applies the
// running document again, which writes every file it renders back.
func reapplyFiles(s *Server, c *echo.Context, a *actionCtx) error {
	if !currentAccess(c).isAdmin() {
		return errJSON(c, http.StatusForbidden, "only a global admin may write a firewall's files back")
	}
	ag, err := s.firewallAgentOf(c, a)
	if ag == nil {
		return err
	}
	st, err := ag.ReapplyIntegrity(c.Request().Context())
	if err != nil {
		return agentError(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"files": st.Files, "findings": len(st.Findings)})
}
