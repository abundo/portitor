// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/confcheck"
	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/models"
	"github.com/labstack/echo/v5"
)

// Renaming physical NICs (dev/design-nic-names.md). The firewall's
// rename-nic action renames the interface in the candidate and has each
// host's agent write the NIC's .link file, which udev applies at the next
// boot; the pending rename is kept in records (nic-rename.json). Until the
// hosts have rebooted with the new names and runNICRename has committed,
// the configuration is frozen: the candidate's store refuses every change
// but the global lists' (nicFreeze), and deploy every commit but that one.

func init() {
	registerAction("/system/firewall", "rename-nic", renameNIC)
	registerAction("/system/firewall", "cancel-nic-rename", cancelNICRename)
	registerAction("/system/firewall", "nic-rename-status", nicRenameStatus)
}

// errNICFrozen refuses a change while a NIC rename waits for a reboot.
var errNICFrozen = errors.New("a NIC rename waits for the firewall's reboot: the configuration takes no other change until the reboot and the rename's commit (or cancel the rename)")

// nicCommitKey marks the context of runNICRename's commit, the one commit
// the freeze lets through.
type nicCommitKey struct{}

// nicFreeze is the candidate store's Guard: while a rename is pending,
// only the global lists may change, and the rename action's own edit
// (nicBypass, set by it under the store's lock right before the guard).
func (s *Server) nicFreeze(before, after *datastore.Tree) error {
	if s.nicBypass.CompareAndSwap(true, false) {
		return nil
	}
	r, err := s.rec.NICRename()
	if err != nil || r == nil {
		return err
	}
	for _, ch := range datastore.Diff(before, after) {
		if !slices.ContainsFunc(globalLists, func(g string) bool { return under(ch.Path, g) }) {
			return errNICFrozen
		}
	}
	return nil
}

// nicCommitAllowed is deploy's part of the freeze.
func (s *Server) nicCommitAllowed(ctx context.Context) error {
	if ctx.Value(nicCommitKey{}) != nil {
		return nil
	}
	r, err := s.rec.NICRename()
	if err != nil {
		return err
	}
	if r != nil {
		return errNICFrozen
	}
	return nil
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
	ctx := c.Request().Context()
	s.nicRenameMu.Lock()
	defer s.nicRenameMu.Unlock()
	msg, err := s.renameNIC(ctx, c, a, in.Interface, in.Name, in.SecondaryDevice)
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
	// zone or VRF of the name, ...), before any host's file is written.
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
	pending, err := s.rec.NICRename()
	if err != nil {
		return "", err
	}
	hosts, err := s.nicHosts(c, a)
	if err != nil {
		return "", err
	}
	if pending == nil {
		changed, err := t.store.Changed(ctx)
		if err != nil {
			return "", err
		}
		if changed {
			return "", bad("the configuration has uncommitted changes: commit or revert them first")
		}
	} else if slices.ContainsFunc(pending.NICs, func(n models.NICRenameNIC) bool { return n.Interface == iface || n.Name == iface }) {
		return "", bad(iface + " is being renamed already")
	}

	// Each host's NIC, by its name there now, and its state.
	rec := pending
	if rec == nil {
		rec = &models.NICRename{Started: time.Now().UTC(), User: currentUser(c).Username}
	}
	nic := models.NICRenameNIC{Interface: iface, Name: name, MACs: map[string]string{}}
	before := map[string]string{} // host -> the NIC's name at boot before, "" none
	for i, h := range hosts {
		st, err := h.agent.Status(ctx)
		if err != nil {
			return "", fmt.Errorf("%s: %w", h.fw.Name, err)
		}
		if st.Pending != nil {
			return "", bad(h.fw.Name + " has a commit waiting for confirmation: confirm or roll it back first")
		}
		device := iface
		if i > 0 && secondaryDevice != "" {
			device = secondaryDevice
		}
		mac := macOf(st, device)
		if mac == "" {
			return "", bad(fmt.Sprintf("%s has no NIC named %s", h.fw.Name, device))
		}
		nic.MACs[h.fw.Name] = mac
		names, err := h.agent.NICNames(ctx)
		if err != nil {
			return "", fmt.Errorf("%s: %w", h.fw.Name, err)
		}
		for _, n := range names.Names {
			if n.MAC == mac {
				before[h.fw.Name] = n.Name
			}
		}
		if !slices.ContainsFunc(rec.Hosts, func(x models.NICRenameHost) bool { return x.FirewallID == h.fw.ID }) {
			sys, err := h.agent.System(ctx)
			if err != nil {
				return "", fmt.Errorf("%s: %w", h.fw.Name, err)
			}
			rec.Hosts = append(rec.Hosts, models.NICRenameHost{FirewallID: h.fw.ID, Name: h.fw.Name, BootTime: sys.BootTime})
		}
	}
	if pending != nil {
		// Extended only until a host has rebooted: its NICs have their new
		// names, and the next commit is the rename's.
		for _, h := range hosts {
			if s.nicHostRebooted(ctx, h, pending) {
				return "", bad(h.fw.Name + " has rebooted since the rename began: wait for its commit, then rename again")
			}
		}
	}
	nic.Before = before

	// The .link files, each host's; taken back on a failure.
	var done []nicHost
	undo := func() {
		for _, h := range done {
			if _, err := h.agent.RenameNIC(context.WithoutCancel(ctx), agentapi.NICRenameRequest{MAC: nic.MACs[h.fw.Name], Name: before[h.fw.Name]}); err != nil {
				slog.Error("nic rename: taking the .link file back", "firewall", h.fw.Name, "err", err)
			}
		}
	}
	for _, h := range hosts {
		if _, err := h.agent.RenameNIC(ctx, agentapi.NICRenameRequest{MAC: nic.MACs[h.fw.Name], Name: name}); err != nil {
			undo()
			return "", fmt.Errorf("%s: %w", h.fw.Name, err)
		}
		done = append(done, h)
	}

	// The configuration's rename: references follow (leafrefs, confcheck).
	// The record is written first, so that the freeze holds from the
	// moment the candidate has the rename.
	rec.NICs = append(rec.NICs, nic)
	if err := s.rec.SetNICRename(rec); err != nil {
		undo()
		return "", err
	}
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
		undo()
		rec.NICs = rec.NICs[:len(rec.NICs)-1]
		if len(rec.NICs) == 0 {
			rec = nil
		}
		if err2 := s.rec.SetNICRename(rec); err2 != nil {
			slog.Error("nic rename: the record", "err", err2)
		}
		return "", err
	}
	for _, h := range hosts {
		if err := s.rec.RememberNICs(h.fw.ID, []string{name}); err != nil {
			slog.Warn("nic rename: known NICs", "err", err)
		}
	}
	slog.Info("nic rename pending", "interface", iface, "name", name, "user", rec.User)
	s.raise("nic.rename-pending", name, fmt.Sprintf("NIC %s is renamed %s at the next reboot; the configuration is frozen until then", iface, name), nil)
	if len(hosts) > 1 {
		return fmt.Sprintf("%s is named %s from the next boot. Reboot both firewalls of the cluster together; the rename is committed when both are back. Until then the configuration takes no other change.", iface, name), nil
	}
	return fmt.Sprintf("%s is named %s from the next boot. Reboot the firewall; the rename is committed when it is back. Until then the configuration takes no other change.", iface, name), nil
}

// nicHostRebooted reports whether the host has booted since the rename
// began; false when its agent doesn't answer.
func (s *Server) nicHostRebooted(ctx context.Context, h nicHost, r *models.NICRename) bool {
	i := slices.IndexFunc(r.Hosts, func(x models.NICRenameHost) bool { return x.FirewallID == h.fw.ID })
	if i < 0 {
		return false
	}
	sys, err := h.agent.System(ctx)
	if err != nil {
		return false
	}
	return rebooted(r.Hosts[i].BootTime, sys.BootTime)
}

// cancelNICRename is the firewall's cancel-nic-rename action.
func cancelNICRename(s *Server, c *echo.Context, a *actionCtx) error {
	if !currentAccess(c).isAdmin() {
		return errJSON(c, http.StatusForbidden, "only a global admin may cancel a NIC rename")
	}
	ctx := c.Request().Context()
	s.nicRenameMu.Lock()
	defer s.nicRenameMu.Unlock()
	r, err := s.rec.NICRename()
	if err != nil {
		return err
	}
	if r == nil {
		return errJSON(c, http.StatusConflict, "no NIC rename is pending")
	}
	hosts, err := s.nicHosts(c, a)
	if err != nil {
		return writeError(c, err)
	}
	for _, h := range hosts {
		if _, err := h.agent.System(ctx); err != nil {
			return agentError(c, fmt.Errorf("%s: %w", h.fw.Name, err))
		}
		// Rebooted without the new names (a .link file that matched
		// nothing): cancelled like before the reboot.
		if renamed, err := nicsRenamed(ctx, h.agent, h.fw.Name, r); err != nil {
			return agentError(c, fmt.Errorf("%s: %w", h.fw.Name, err))
		} else if renamed && s.nicHostRebooted(ctx, h, r) {
			return errJSON(c, http.StatusConflict, h.fw.Name+" has rebooted with the new names: the rename can't be cancelled; rename the NICs back instead, once it is committed")
		}
	}
	for _, n := range r.NICs {
		for _, h := range hosts {
			if _, err := h.agent.RenameNIC(ctx, agentapi.NICRenameRequest{MAC: n.MACs[h.fw.Name], Name: n.Before[h.fw.Name]}); err != nil {
				return agentError(c, fmt.Errorf("%s: %w", h.fw.Name, err))
			}
		}
	}
	if err := s.rec.SetNICRename(nil); err != nil {
		return err
	}
	t, err := s.tree()
	if err != nil {
		return err
	}
	if err := t.store.Discard(ctx, ""); err != nil {
		return errJSON(c, http.StatusConflict, "the NICs keep their names, but the configuration's renames could not be reverted: "+err.Error())
	}
	for _, n := range r.NICs {
		s.clear("nic.rename-pending", n.Name, "the rename of "+n.Interface+" was cancelled")
	}
	slog.Info("nic rename cancelled", "user", currentUser(c).Username)
	return c.JSON(http.StatusOK, map[string]any{"message": "The NIC rename was cancelled: the NICs keep their names and the configuration's renames are reverted."})
}

// nicRenameStatus is the firewall's nic-rename-status view.
func nicRenameStatus(s *Server, c *echo.Context, a *actionCtx) error {
	r, err := s.rec.NICRename()
	if err != nil {
		return err
	}
	if r == nil {
		return c.JSON(http.StatusOK, map[string]any{"pending": false})
	}
	ctx := c.Request().Context()
	type host struct {
		Name     string `json:"name"`
		Rebooted bool   `json:"rebooted"`
		Renamed  bool   `json:"renamed"`
		Error    string `json:"error,omitempty"`
	}
	type nic struct {
		Interface string `json:"interface"`
		Name      string `json:"name"`
	}
	out := struct {
		Pending bool   `json:"pending"`
		User    string `json:"user"`
		Started string `json:"started"`
		Error   string `json:"error,omitempty"`
		NICs    []nic  `json:"nics"`
		Hosts   []host `json:"hosts"`
	}{Pending: true, User: r.User, Started: r.Started.Format(time.RFC3339), Error: r.Error, NICs: []nic{}, Hosts: []host{}}
	for _, n := range r.NICs {
		out.NICs = append(out.NICs, nic{n.Interface, n.Name})
	}
	for _, rh := range r.Hosts {
		h := host{Name: rh.Name}
		ag, _, err := s.firewallAgent(rh.FirewallID)
		if err == nil {
			var renamed bool
			if renamed, err = nicsRenamed(ctx, ag, rh.Name, r); err == nil {
				h.Renamed = renamed
				h.Rebooted = s.nicHostRebooted(ctx, nicHost{fw: models.Firewall{Base: models.Base{ID: rh.FirewallID}}, agent: ag}, r)
			}
		}
		if err != nil {
			h.Error = err.Error()
		}
		out.Hosts = append(out.Hosts, h)
	}
	return c.JSON(http.StatusOK, out)
}

// nicsRenamed reports whether every NIC of the rename has its new name on
// the host (by MAC address, wherever it is).
func nicsRenamed(ctx context.Context, ag agentAPI, firewall string, r *models.NICRename) (bool, error) {
	st, err := ag.Status(ctx)
	if err != nil {
		return false, err
	}
	for _, n := range r.NICs {
		mac := n.MACs[firewall]
		if mac == "" {
			continue
		}
		if !slices.ContainsFunc(st.NICs, func(x agentapi.NICStatus) bool {
			return x.Name == n.Name && (strings.EqualFold(x.PermMAC, mac) || strings.EqualFold(x.MAC, mac))
		}) {
			return false, nil
		}
	}
	return true, nil
}

// nicRenameCheck is how often runNICRename looks.
const nicRenameCheck = 15 * time.Second

// runNICRename commits a pending NIC rename once every host has its NICs
// under their new names (after its reboot), until ctx is done. Not on a
// replica: the primary's portitor-config commits.
func (s *Server) runNICRename(ctx context.Context) {
	t := time.NewTicker(nicRenameCheck)
	defer t.Stop()
	for {
		if !s.isReplica() {
			s.nicRenameStep(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// nicRenameStep is one look: it commits when every host is renamed.
func (s *Server) nicRenameStep(ctx context.Context) {
	s.nicRenameMu.Lock()
	defer s.nicRenameMu.Unlock()
	r, err := s.rec.NICRename()
	if err != nil || r == nil {
		if err != nil {
			slog.Error("nic rename", "err", err)
		}
		return
	}
	for _, h := range r.Hosts {
		ag, _, err := s.firewallAgent(h.FirewallID)
		if err != nil {
			return
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		ok, err := nicsRenamed(cctx, ag, h.Name, r)
		cancel()
		if err != nil || !ok {
			return
		}
	}
	slog.Info("nic rename: every host has the new names; committing")
	// No confirm window: nobody is there to confirm (Settings' confirm
	// timeout would leave it pending); a cluster's hosts are confirmed
	// together all the same.
	noConfirm := 0
	res, err := s.deployCandidate(context.WithValue(ctx, nicCommitKey{}, true), "nic-rename", &noConfirm)
	if err == nil && res != nil && res.Status != "applied" {
		err = fmt.Errorf("the commit's status is %s", res.Status)
	}
	if err != nil {
		slog.Error("nic rename: commit failed", "err", err)
		if r.Error != err.Error() {
			r.Error = err.Error()
			if err2 := s.rec.SetNICRename(r); err2 != nil {
				slog.Error("nic rename: the record", "err", err2)
			}
			s.raise("nic.rename-failed", "", "The NIC rename could not be committed after the reboot (it is tried again): "+err.Error(), nil)
		}
		return
	}
	if err := s.rec.SetNICRename(nil); err != nil {
		slog.Error("nic rename: the record", "err", err)
		return
	}
	for _, n := range r.NICs {
		s.clear("nic.rename-pending", n.Name, n.Interface+" is "+n.Name+" now")
	}
	s.clear("nic.rename-failed", "", "the NIC rename is committed")
	slog.Info("nic rename committed; the configuration takes changes again")
}
