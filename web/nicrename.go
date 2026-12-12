// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/confcheck"
	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/models"
	"github.com/labstack/echo/v5"
)

// Renaming physical NICs (dev/design-nic-names.md). The firewall's
// rename-nic action has each host's agent record the NIC's coming name
// (by its MAC address) and renames the interface in the candidate; the
// next commit's apply renames the NIC, and its .link file keeps the name
// at boot. An edit may not rename such an interface itself (nicGuard).

func init() {
	registerAction("/system/firewall", "rename-nic", renameNIC)
}

// nicGuard is the candidate store's Guard: it lets the rename action's
// own edit through (nicBypass, set by it under the store's lock right
// before the guard) and refuses any other rename of a NIC.
func (s *Server) nicGuard(before, after *datastore.Tree) error {
	if s.nicBypass.CompareAndSwap(true, false) {
		return nil
	}
	return s.nicRenamedByEdit(before, after)
}

// nicRenamedByEdit refuses an edit that renames a physical interface named
// after a NIC a host has reported (known NICs) to a name no host has: the
// hosts' agents must learn which NIC is meant, so only the rename-nic
// action may do that. A name no host has reported (a port configured wrong) may be
// corrected by an edit.
func (s *Server) nicRenamedByEdit(before, after *datastore.Tree) error {
	fws, err := s.rec.Firewalls()
	if err != nil {
		return nil // the check is a help, never a reason to refuse every edit
	}
	var known []string
	for _, fw := range fws {
		if names, err := s.rec.KnownNICs(fw.ID); err == nil {
			known = append(known, names...)
		}
	}
	if old, name := renamedNIC(before, after, known); old != "" {
		return bad(fmt.Sprintf("%s is a network card: renaming it to %s takes the firewall's rename-nic action (in the GUI, change its name in the interface's form)", old, name))
	}
	return nil
}

// renamedNIC is a physical interface, named after a known NIC, that after
// has under another name (the entry otherwise the same, in the same place)
// where before had none of that name: the old and new names, or "".
func renamedNIC(before, after *datastore.Tree, known []string) (string, string) {
	// The entry's own leaves and leaf-lists but its name.
	key := func(e *datastore.Node) string {
		leaves := maps.Clone(e.Leaves)
		delete(leaves, "name")
		b, _ := json.Marshal([]any{leaves, e.LeafLists})
		return string(b)
	}
	byParent := func(t *datastore.Tree) map[string][]*datastore.Node {
		out := map[string][]*datastore.Node{"": t.Root.Lists["interface"]}
		for _, vf := range t.Root.Lists[datastore.VFList] {
			out[vf.Leaf("name")] = vf.Lists["interface"]
		}
		return out
	}
	has := func(list []*datastore.Node, name string) bool {
		return slices.ContainsFunc(list, func(e *datastore.Node) bool { return e.Leaf("name") == name })
	}
	afterBy := byParent(after)
	for parent, list := range byParent(before) {
		now := afterBy[parent]
		for _, e := range list {
			old := e.Leaf("name")
			if e.Leaf("type") != fwconfig.KindPhysical || !slices.Contains(known, old) || has(now, old) {
				continue
			}
			for _, n := range now {
				if n.Leaf("type") == fwconfig.KindPhysical && !has(list, n.Leaf("name")) &&
					!slices.Contains(known, n.Leaf("name")) && key(n) == key(e) {
					return old, n.Leaf("name")
				}
			}
		}
	}
	return "", ""
}

// nicHost is a firewall of the configuration: the one the action runs on,
// and its cluster secondary.
type nicHost struct {
	fw    models.Firewall
	agent agentAPI
}

// nicHosts are the firewall of the action's entry and its secondary.
func (s *Server) nicHosts(c *echo.Context, a *actionCtx) ([]nicHost, error) {
	name := a.entry.Leaf("name")
	fws, err := s.firewalls()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(fws, func(f models.Firewall) bool { return f.Name == name })
	if i < 0 {
		return nil, bad("no firewall " + name + " has been committed")
	}
	if fws[i].HAPrimaryID != nil {
		return nil, bad(name + " is a cluster's secondary: run the action on its primary, which renames the NIC on both")
	}
	hosts := []models.Firewall{fws[i]}
	for _, f := range fws {
		if f.HAPrimaryID != nil && *f.HAPrimaryID == fws[i].ID {
			hosts = append(hosts, f)
		}
	}
	var out []nicHost
	for _, f := range hosts {
		ag, _, err := s.firewallAgent(f.ID)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		out = append(out, nicHost{fw: f, agent: ag})
	}
	return out, nil
}

// physicalInterface is the configuration's physical interface of the
// name, of the host or a virtual firewall; nil when there is none.
func physicalInterface(t *datastore.Tree, name string) *datastore.Node {
	for _, e := range allInterfaces(t) {
		if e.Leaf("name") == name && e.Leaf("type") == fwconfig.KindPhysical {
			return e
		}
	}
	return nil
}

// allInterfaces are the host's and every virtual firewall's interfaces.
func allInterfaces(t *datastore.Tree) []*datastore.Node {
	out := slices.Clone(t.Root.Lists["interface"])
	for _, vf := range t.Root.Lists[datastore.VFList] {
		out = append(out, vf.Lists["interface"]...)
	}
	return out
}

// macOf is the permanent MAC address of the host's NIC of the name,
// wherever it is: not a cluster's shared address, which the NIC doesn't
// have at boot.
func macOf(st *agentapi.Status, device string) string {
	for _, n := range st.NICs {
		if n.Name != device {
			continue
		}
		if n.PermMAC != "" {
			return strings.ToLower(n.PermMAC)
		}
		if n.MAC != "" {
			return strings.ToLower(n.MAC)
		}
	}
	return ""
}

// renameNIC is the firewall's rename-nic action.
func renameNIC(s *Server, c *echo.Context, a *actionCtx) error {
	if !currentAccess(c).isAdmin() {
		return errJSON(c, http.StatusForbidden, "only a global admin may rename a NIC")
	}
	if s.isReplica() {
		return errJSON(c, http.StatusConflict, "this is the cluster secondary: rename the NIC on the primary")
	}
	var in struct {
		Interface       string `json:"interface"`
		Name            string `json:"name"`
		SecondaryDevice string `json:"secondary-device"`
	}
	if err := json.Unmarshal(a.body, &in); err != nil {
		return errJSON(c, http.StatusBadRequest, err.Error())
	}
	s.nicRenameMu.Lock()
	defer s.nicRenameMu.Unlock()
	msg, err := s.renameNIC(c.Request().Context(), c, a, in.Interface, in.Name, in.SecondaryDevice)
	if err != nil {
		var br *badRequest
		if errors.As(err, &br) {
			return errJSON(c, http.StatusBadRequest, br.msg)
		}
		return editError(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"message": msg})
}

func (s *Server) renameNIC(ctx context.Context, c *echo.Context, a *actionCtx, iface, name, secondaryDevice string) (string, error) {
	if msg := fwconfig.CheckNICName(name); msg != "" {
		return "", bad("name " + name + ": " + msg)
	}
	t, err := s.tree()
	if err != nil {
		return "", err
	}
	cand, err := t.store.Candidate(ctx)
	if err != nil {
		return "", err
	}
	if physicalInterface(cand, iface) == nil {
		return "", bad("no physical interface " + iface + " in the configuration")
	}
	for _, e := range allInterfaces(cand) {
		if e.Leaf("name") == name {
			return "", bad("an interface is named " + name + " already")
		}
	}
	// The rename tried on a copy first, checked as the edit will be (a
	// zone or VRF of the name, ...), before any host is told.
	scope, err := s.deployScope(currentAccess(c))
	if err != nil {
		return "", err
	}
	trial := cand.Clone()
	if err := trial.Rename(datastore.PathOf(physicalInterface(trial, iface)), []string{name}); err != nil {
		return "", err
	}
	if err := confcheck.Normalize(cand, trial, datastore.ChangedEntries(cand, trial)); err != nil {
		return "", err
	}
	if _, _, err := s.checkEdit(s.treeAccessOf(c), scope, cand, trial); err != nil {
		return "", err
	}
	hosts, err := s.nicHosts(c, a)
	if err != nil {
		return "", err
	}

	// Each host's NIC, by its name there now: every host is asked before
	// any is told.
	macs := make([]string, len(hosts))
	devices := make([]string, len(hosts))
	for i, h := range hosts {
		st, err := h.agent.Status(ctx)
		if err != nil {
			return "", fmt.Errorf("%s: %w", h.fw.Name, err)
		}
		devices[i] = iface
		if i > 0 && secondaryDevice != "" {
			devices[i] = secondaryDevice
		}
		if macs[i] = macOf(st, devices[i]); macs[i] == "" {
			return "", bad(fmt.Sprintf("%s has no NIC named %s", h.fw.Name, devices[i]))
		}
	}
	// The agents may name the NIC so: nothing changes on a host until a
	// commit's document names it so.
	for i, h := range hosts {
		if _, err := h.agent.RenameNIC(ctx, agentapi.NICRenameRequest{MAC: macs[i], From: devices[i], Name: name}); err != nil {
			return "", fmt.Errorf("%s: %w", h.fw.Name, err)
		}
	}
	// The configuration's rename: references follow (leafrefs, confcheck).
	_, err = s.userEdit(c, func(work *datastore.Tree) error {
		e := physicalInterface(work, iface)
		if e == nil {
			return bad("no physical interface " + iface + " in the configuration")
		}
		if err := work.Rename(datastore.PathOf(e), []string{name}); err != nil {
			return err
		}
		s.nicBypass.Store(true)
		return nil
	})
	s.nicBypass.Store(false)
	if err != nil {
		return "", err
	}
	for _, h := range hosts {
		if err := s.rec.RememberNICs(h.fw.ID, []string{name}); err != nil {
			slog.Warn("nic rename: known NICs", "err", err)
		}
	}
	slog.Info("nic rename", "interface", iface, "name", name, "user", currentUser(c).Username)
	if len(hosts) > 1 {
		return fmt.Sprintf("%s is renamed %s in the configuration. The commit renames the network card on both firewalls; its link goes down for a moment.", iface, name), nil
	}
	return fmt.Sprintf("%s is renamed %s in the configuration. The commit renames the network card; its link goes down for a moment.", iface, name), nil
}
