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
	"unicode"

	"github.com/labstack/echo/v5"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/agentclient"
	"github.com/abundo/portitor/internal/builder"
	"github.com/abundo/portitor/internal/buildinfo"
	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
	"github.com/abundo/portitor/models"
)

// A commit deploys to every firewall whose document changed (all of them
// when none did, which applies the configuration again). It is numbered
// by Settings.LastCommit, which names its configuration's snapshot for Revert;
// each firewall it deploys to gets a Deployment with that firewall's own
// generation. Several firewalls change together: each apply waits for
// confirmation, so when one fails the others are rolled back at once, and
// without a confirm timeout they are confirmed as soon as all succeeded.

// jointConfirm is the confirm window of a commit to several firewalls
// without a confirm timeout: long enough to apply them all.
const jointConfirm = 300

// errPending refuses a commit while a change waits for confirmation.
var errPending = errors.New("a deployment is waiting for confirmation; confirm or roll it back first")

// commitResult is what a commit did on each firewall it deployed to.
type commitResult struct {
	Commit int64 `json:"commit"`
	// Status is failed when a firewall failed, else pending when the
	// change waits for confirmation, else applied.
	Status      string              `json:"status"`
	Deployments []models.Deployment `json:"deployments"`
	// Results are the agents' answers, by firewall name.
	Results map[string]*agentapi.ApplyResult `json:"results"`
	// Replication: on an HA primary, whether the secondary has copied the
	// commit (replication.go).
	Replication *replicationStatus `json:"replication,omitempty"`
}

type commitTarget struct {
	fw  models.Firewall
	a   agentAPI
	doc *fwconfig.Document
	dep models.Deployment
	// skip: an HA host that can't be reached while its peer can; it
	// catches up when it answers (witness.go).
	skip bool
}

// commitPlan is a commit once prepared: what it deploys, to whom, and with
// what confirm window. The phases below take it in turn (deploy), and each
// can run on its own over agents that are fakes.
type commitPlan struct {
	commit  int64
	st      *models.Settings
	fws     []models.Firewall
	targets []*commitTarget
	only    map[string]bool
	tree    *datastore.Tree
	// runs is what runs once the commit applies: the tree, or for some
	// instances only, the running configuration with those from the tree.
	runs *datastore.Tree
	// confirm is the commit's confirm timeout, applyConfirm the one the
	// agents get: several firewalls apply together, so each waits for the
	// others (jointConfirm without a timeout).
	confirm, applyConfirm int
	together              bool
	// note is the committer's comment and reference.
	note commitNote
}

// commitNote is what a committer says of a commit (Settings' commit
// comment): what was done, and a reference such as a ticket id. Both are
// kept with the commit's deployments.
type commitNote struct {
	Comment, Reference string
}

// check refuses a note that is too long or holds control characters.
func (n commitNote) check() error {
	for _, f := range []struct {
		name, v string
		max     int
	}{{"comment", n.Comment, 500}, {"reference", n.Reference, 100}} {
		if len(f.v) > f.max {
			return &fwconfig.ValidationError{Problems: []string{fmt.Sprintf("the commit's %s is longer than %d characters", f.name, f.max)}}
		}
		if strings.IndexFunc(f.v, unicode.IsControl) >= 0 {
			return &fwconfig.ValidationError{Problems: []string{"the commit's " + f.name + " may not hold control characters"}}
		}
	}
	return nil
}

// deploy commits the configuration tree: it builds each firewall's
// document, applies the changed ones, records the deployments and keeps
// the configuration as the commit's. timeout nil takes the confirm timeout
// from the settings. only names the instances to deploy from the tree
// (nil: everything); see buildDoc.
//
// The order of the phases matters: the agents are all asked for a pending
// change before any is applied, the numbers are burned before the first
// apply, and the deployments are recorded even when an apply failed.
func (s *Server) deploy(ctx context.Context, username string, note commitNote, timeout *int, only map[string]bool, tree *datastore.Tree) (*commitResult, error) {
	if err := s.nicCommitAllowed(ctx); err != nil {
		return nil, err
	}
	s.deployMu.Lock()
	defer s.deployMu.Unlock()
	defer s.notifyReplica()
	if only == nil {
		// The global lists are written by others meanwhile (a password
		// changed while this commit was prepared): what a full commit makes
		// run of them is the candidate as it is now, not as it was cloned.
		t, err := s.tree()
		if err != nil {
			return nil, err
		}
		fresh, err := t.store.Candidate(ctx)
		if err != nil {
			return nil, err
		}
		tree = tree.Clone()
		tree.CopyLists(fresh, t.globals...)
	}
	return s.deployLocked(ctx, username, note, timeout, only, tree)
}

// deployLocked is deploy with s.deployMu held.
func (s *Server) deployLocked(ctx context.Context, username string, note commitNote, timeout *int, only map[string]bool, tree *datastore.Tree) (*commitResult, error) {
	if err := note.check(); err != nil {
		return nil, err
	}
	p, err := s.prepareCommit(ctx, timeout, only, tree)
	if err != nil {
		return nil, err
	}
	p.note = note
	if err := s.checkAgents(ctx, p); err != nil {
		s.commitFailed(username, err)
		return nil, err
	}
	if err := s.reserveNumbers(p); err != nil {
		return nil, err
	}
	res, applyErr := s.applyTargets(ctx, p, username)
	if applyErr != nil {
		s.commitFailed(username, applyErr)
	}
	s.settleTargets(ctx, p, applyErr)
	if err := s.recordDeployments(p, res); err != nil {
		return nil, err
	}
	return res, applyErr
}

// prepareCommit builds the documents and picks the firewalls to deploy to,
// checks what the commit may not do (a firewall's problems, an instance
// admin's limits) and keeps the configuration as the commit's. It asks no
// agent and changes nothing the agents see.
func (s *Server) prepareCommit(ctx context.Context, timeout *int, only map[string]bool, tree *datastore.Tree) (*commitPlan, error) {
	// The settings of the tree: deploy may run under the candidate's lock
	// (a commit from the CLI), so not the candidate's.
	st, err := s.settingsOf(tree)
	if err != nil {
		return nil, err
	}
	fws, err := s.firewalls()
	if err != nil {
		return nil, err
	}
	if only != nil {
		// An instance admin's commit builds what runs of the global lists (the
		// users) too, not what is only in the candidate.
		run, err := s.treeState.store.Running(ctx)
		if err != nil {
			return nil, err
		}
		tree = tree.Clone()
		tree.CopyLists(run, s.treeState.globals...)
	}
	targets, same, err := s.commitTargets(builder.Input{Rec: s.rec, Tree: tree}, fws, only)
	if err == nil {
		// Nothing changed: all are applied again.
		if len(targets) == 0 {
			targets = same
		}
		if len(targets) == 0 {
			err = bad("there is nothing to deploy")
		}
	}
	if err != nil {
		return nil, err
	}
	if err := validateTargets(targets); err != nil {
		return nil, err
	}
	if errs := s.firewallProblems(tree); len(errs) > 0 {
		problems := make([]string, len(errs))
		for i, e := range errs {
			problems[i] = e.Error()
		}
		return nil, &fwconfig.ValidationError{Problems: problems}
	}
	// An instance admin's commit: what they may not change.
	if only != nil {
		run, err := treeBackend{s}.Running(ctx)
		if err != nil {
			return nil, err
		}
		if err := tenantTreeCheck(run, tree, only); err != nil {
			return nil, err
		}
	}
	runs := tree
	if only != nil {
		if runs, err = s.mergeRunning(ctx, tree, only); err != nil {
			return nil, err
		}
	}
	commit := st.LastCommit + 1
	if err := s.saveCommit(runs, commit); err != nil {
		return nil, err
	}
	// The global lists of what is committed run from now on.
	if err := s.saveGlobals(runs); err != nil {
		return nil, err
	}
	confirm := st.ConfirmTimeout
	if timeout != nil {
		confirm = *timeout
	}
	return &commitPlan{commit: commit, st: st, fws: fws, targets: targets, only: only, tree: tree, runs: runs, confirm: confirm}, nil
}

// validateTargets checks each document again, whatever built it: nothing
// invalid is sent to an agent (which checks it again itself, as it trusts
// nothing).
func validateTargets(targets []*commitTarget) error {
	for _, t := range targets {
		if err := t.doc.Validate(); err != nil {
			return fmt.Errorf("firewall %s: %w", t.fw.Name, err)
		}
	}
	return nil
}

// checkAgents asks every target's agent whether it is waiting for a
// confirmation (the commit is refused then, before anything is applied) and
// marks the targets to skip: an HA host that can't be reached is skipped
// when its peer can be (the witness keeps it fenced unless it hears that
// peer). It also sets the plan's confirm windows.
func (s *Server) checkAgents(ctx context.Context, p *commitPlan) error {
	var err error
	reached := map[uint]bool{}
	var unreached []*commitTarget
	var reachErr error
	for _, t := range p.targets {
		if t.a, err = s.newAgent(&t.fw); err != nil {
			return bad(fmt.Sprintf("firewall %s: %v", t.fw.Name, err))
		}
		// The history may not know yet that a change timed out.
		as, err := t.a.Status(ctx)
		if err != nil && agentclient.Refused(err) {
			// It answers but refuses (a wrong token): not skipped as
			// unreachable, which it isn't.
			return bad(fmt.Sprintf("firewall %s: %v", t.fw.Name, err))
		}
		if err != nil {
			unreached = append(unreached, t)
			reachErr = fmt.Errorf("firewall %s: %w", t.fw.Name, err)
			continue
		}
		reached[t.fw.ID] = true
		if as.Pending != nil {
			return errPending
		}
	}
	for _, t := range unreached {
		peer := haPeerOf(p.fws, t.fw)
		if peer == 0 || (!reached[peer] && !s.answers(ctx, p.fws, peer)) {
			return reachErr
		}
		t.skip = true
	}
	applying := 0
	for _, t := range p.targets {
		if !t.skip {
			applying++
		}
	}
	p.together = applying > 1
	p.applyConfirm = p.confirm
	if p.together && p.applyConfirm == 0 {
		p.applyConfirm = jointConfirm
	}
	return nil
}

// reserveNumbers burns the commit's number and each firewall's generation
// even if the apply fails, so every attempt an agent sees has a unique one.
func (s *Server) reserveNumbers(p *commitPlan) error {
	p.st.LastCommit = p.commit
	if err := s.rec.SetLastCommit(p.commit); err != nil {
		return err
	}
	for _, t := range p.targets {
		if err := s.rec.SetGeneration(t.fw.ID, t.doc.Generation); err != nil {
			return err
		}
	}
	return nil
}

// applyTargets applies the document to each target in turn, noting the
// outcome in its deployment: a skipped one is left, and after a failure the
// rest are not tried. The error is the failure's.
func (s *Server) applyTargets(ctx context.Context, p *commitPlan, username string) (*commitResult, error) {
	res := &commitResult{Commit: p.commit, Status: "applied", Deployments: []models.Deployment{}, Results: map[string]*agentapi.ApplyResult{}}
	var applyErr error
	for _, t := range p.targets {
		docJSON, _ := json.Marshal(t.doc.Redacted())
		t.dep = models.Deployment{FirewallID: t.fw.ID, CommitID: p.commit, Generation: t.doc.Generation, Username: username,
			Comment: p.note.Comment, Reference: p.note.Reference,
			Document: string(docJSON), DocHash: docHash(*t.doc), Instances: models.StringList{}}
		if p.only != nil {
			t.dep.Instances = sortedNames(onlyOn(p.only, t.doc))
		}
		if t.skip {
			t.dep.Status, t.dep.Message = "skipped", "not reachable; it catches up when it answers"
			continue
		}
		if applyErr != nil {
			t.dep.Status, t.dep.Message = "failed", "not applied: firewall "+failedName(p.targets)+" failed"
			continue
		}
		r, err := t.a.Apply(ctx, *t.doc, p.applyConfirm)
		switch {
		case err != nil:
			applyErr = fmt.Errorf("firewall %s: %w", t.fw.Name, err)
			if !p.together {
				applyErr = err
			}
			t.dep.Status, t.dep.Message = "failed", err.Error()
			var ae *agentclient.Error
			if errors.As(err, &ae) && ae.Result != nil {
				r = ae.Result
				switch {
				case ae.Result.RollbackErrors != "":
					t.dep.Message += " (restoring the previous configuration failed: " + ae.Result.RollbackErrors + ")"
				case ae.Result.RolledBack:
					t.dep.Message += " (previous configuration restored)"
				}
			}
		case r.ConfirmBy != nil:
			t.dep.Status = "pending"
			t.dep.Message = "confirm before " + r.ConfirmBy.Local().Format(time.TimeOnly)
		default:
			t.dep.Status = "applied"
		}
		if r != nil {
			t.dep.Log = strings.Join(r.Log, "\n")
		}
		res.Results[t.fw.Name] = r
	}
	return res, applyErr
}

// settleTargets finishes what several firewalls applied together: when one
// failed the others, waiting for confirmation, are rolled back; without a
// confirm timeout they are all confirmed. A single firewall's change stays
// as it is (confirmed by the browser or rolled back by its agent).
func (s *Server) settleTargets(ctx context.Context, p *commitPlan, applyErr error) {
	switch {
	case applyErr != nil && p.together:
		for _, t := range p.targets {
			if t.dep.Status != "pending" {
				continue
			}
			if err := s.finishTarget(context.WithoutCancel(ctx), t, false); err != nil {
				t.dep.Message = "rolling back after firewall " + failedName(p.targets) + " failed: " + err.Error()
				continue
			}
			t.dep.Status, t.dep.Message = "rolled_back", "rolled back: firewall "+failedName(p.targets)+" failed"
		}
	case p.together && p.confirm == 0:
		for _, t := range p.targets {
			if t.skip {
				continue
			}
			if err := s.finishTarget(context.WithoutCancel(ctx), t, true); err != nil {
				t.dep.Message = "confirming: " + err.Error()
				continue
			}
			t.dep.Status, t.dep.Message = "applied", ""
		}
	}
}

// pruneDeployments forgets the deployments beyond what the settings keep.
func (s *Server) pruneDeployments(st *models.Settings) {
	var older time.Time
	if st.KeepDeploymentDays > 0 {
		older = time.Now().AddDate(0, 0, -st.KeepDeploymentDays)
	}
	if err := s.rec.PruneDeployments(st.KeepDeployments, older); err != nil {
		slog.Warn("pruning the deployment history", "err", err)
	}
}

// recordDeployments writes each target's deployment and sets the commit's
// status, keeps the documents that run, and tidies up after the commit.
func (s *Server) recordDeployments(p *commitPlan, res *commitResult) error {
	for _, t := range p.targets {
		if err := s.rec.RecordDeployment(&t.dep); err != nil {
			return err
		}
		res.Deployments = append(res.Deployments, t.dep)
		switch t.dep.Status {
		case "failed", "rolled_back":
			res.Status = "failed"
			continue
		case "pending":
			if res.Status == "applied" {
				res.Status = "pending"
			}
		}
		if err := s.keepDocument(t.doc, p.commit, t.fw.ID); err != nil {
			slog.Warn("keeping the deployed document", "firewall", t.fw.Name, "err", err)
		}
	}
	s.pruneSnapshots()
	s.pruneDeployments(p.st)
	// The store's lock may be held (a CLI or NETCONF commit): the trees
	// are at hand.
	if res.Status == "applied" {
		if err := s.dropInstanceRoles(p.tree, p.runs); err != nil {
			slog.Warn("removing the roles of deleted virtual firewalls", "err", err)
		}
	}
	return nil
}

// dropStaleRoles removes the roles of the instances gone from running and
// the candidate, once a commit is live (dropInstanceRoles).
func (s *Server) dropStaleRoles(ctx context.Context) {
	t, err := s.tree()
	if err != nil {
		return
	}
	cand, err := t.store.Candidate(ctx)
	if err != nil {
		return
	}
	run, err := t.store.Running(ctx)
	if err != nil {
		return
	}
	if err := s.dropInstanceRoles(cand, run); err != nil {
		slog.Warn("removing the roles of deleted virtual firewalls", "err", err)
	}
}

// commitTargets builds each firewall's document and picks the firewalls
// a commit deploys to: those whose document changed, or all of them when
// none did. Problems come back as one *fwconfig.ValidationError, each
// named by its firewall when there are several.
func (s *Server) commitTargets(in builder.Input, fws []models.Firewall, only map[string]bool) (changed, same []*commitTarget, err error) {
	var problems []string
	for _, fw := range fws {
		doc, err := s.buildDoc(in, &fw, fw.Generation+1, only)
		var ve *fwconfig.ValidationError
		switch {
		case errors.As(err, &ve):
			for _, p := range ve.Problems {
				problems = append(problems, firewallProblem(fws, fw, p))
			}
			continue
		case err != nil:
			return nil, nil, err
		case doc == nil:
			continue
		}
		t := &commitTarget{fw: fw, doc: doc}
		live, err := s.liveDeployment(fw.ID)
		if err != nil {
			return nil, nil, err
		}
		if live != nil && live.DocHash == docHash(*doc) {
			same = append(same, t)
		} else {
			changed = append(changed, t)
		}
	}
	if len(problems) > 0 {
		return nil, nil, &fwconfig.ValidationError{Problems: problems}
	}
	return changed, same, nil
}

// firewallProblem names the firewall of a problem when there are several.
func firewallProblem(fws []models.Firewall, fw models.Firewall, p string) string {
	if len(fws) < 2 {
		return p
	}
	return fw.Name + ": " + p
}

func failedName(targets []*commitTarget) string {
	for _, t := range targets {
		if t.dep.Status == "failed" && !strings.HasPrefix(t.dep.Message, "not applied") {
			return t.fw.Name
		}
	}
	return ""
}

// onlyOn is the part of only that doc holds.
func onlyOn(only map[string]bool, doc *fwconfig.Document) map[string]bool {
	out := map[string]bool{}
	for _, in := range doc.Instances {
		if only[in.Name] {
			out[in.Name] = true
		}
	}
	return out
}

// buildDoc builds a firewall's document from the tree. With only nil it is
// everything on the firewall; otherwise only those instances come from it
// and the rest from the firewall's live document, and it is nil when only
// names nothing on the firewall. Problems come back as a
// *fwconfig.ValidationError alongside the document.
func (s *Server) buildDoc(in builder.Input, fw *models.Firewall, gen int64, only map[string]bool) (*fwconfig.Document, error) {
	if only == nil {
		return builder.BuildFirewall(in, gen, fw.ID)
	}
	if len(only) == 0 {
		return nil, errForbidden
	}
	runs := fw.Name
	if fw.HAPrimaryID != nil {
		primary, err := s.rec.Firewall(*fw.HAPrimaryID)
		if err != nil {
			return nil, err
		}
		runs = primary.Name
	}
	mine := map[string]bool{}
	for _, n := range instancesOn(in.Tree, runs) {
		if only[n] {
			mine[n] = true
		}
	}
	if len(mine) == 0 {
		return nil, nil
	}
	live, err := s.liveDocument(fw.ID)
	if err != nil {
		return nil, err
	}
	part, err := builder.BuildFirewallInstances(in, gen, fw.ID, mine)
	var problems []string
	var ve *fwconfig.ValidationError
	if errors.As(err, &ve) {
		problems = ve.Problems
	} else if err != nil {
		return nil, err
	}
	doc := mergeInstances(live, part)
	doc.Generation = gen
	if err := doc.Validate(); err != nil {
		if errors.As(err, &ve) {
			problems = append(problems, ve.Problems...)
		} else {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return doc, &fwconfig.ValidationError{Problems: problems}
	}
	return doc, nil
}

// latestDeployment is the firewall's latest deployment, or nil.
func (s *Server) latestDeployment(firewallID uint) (*models.Deployment, error) {
	return s.rec.LatestDeployment(firewallID)
}

// liveDeployment is the latest deployment the firewall runs (or runs
// pending confirmation); a failed or rolled back one left the previous
// one in place.
func (s *Server) liveDeployment(firewallID uint) (*models.Deployment, error) {
	return s.rec.LiveDeployment(firewallID)
}

// pendingDeployments are the firewalls' latest deployments that wait for
// confirmation.
func (s *Server) pendingDeployments() ([]models.Deployment, error) {
	fws, err := s.firewalls()
	if err != nil {
		return nil, err
	}
	var out []models.Deployment
	for _, fw := range fws {
		dep, err := s.liveDeployment(fw.ID)
		if err != nil {
			return nil, err
		}
		if dep != nil && dep.Status == "pending" {
			out = append(out, *dep)
		}
	}
	return out, nil
}

// settlePending is pendingDeployments after asking the agents of their
// firewalls whether they still hold them (firewallStatus): one rolled back
// on timeout, or settled on the console, no longer waits. Nothing else
// asks when no GUI polls the status, as on portitor-config. An agent that
// can't be reached leaves its deployment pending.
func (s *Server) settlePending(ctx context.Context) ([]models.Deployment, error) {
	deps, err := s.pendingDeployments()
	if err != nil || len(deps) == 0 {
		return deps, err
	}
	fws, err := s.firewalls()
	if err != nil {
		return nil, err
	}
	for _, fw := range fws {
		if slices.ContainsFunc(deps, func(d models.Deployment) bool { return d.FirewallID == fw.ID }) {
			_, _ = s.firewallStatus(ctx, &fw)
		}
	}
	return s.pendingDeployments()
}

// liveCommit is the newest commit that the firewalls run: each firewall
// runs its live deployment's commit or the configuration at a later one, since
// a commit skips the firewalls it does not change. 0: nothing deployed.
func (s *Server) liveCommit() (int64, error) {
	fws, err := s.firewalls()
	if err != nil {
		return 0, err
	}
	var commit int64
	for _, fw := range fws {
		dep, err := s.liveDeployment(fw.ID)
		if err != nil {
			return 0, err
		}
		if dep != nil && dep.CommitID > commit {
			commit = dep.CommitID
		}
	}
	return commit, nil
}

func (s *Server) handleDeployApply(c *echo.Context) error {
	var req struct {
		ConfirmTimeout *int     `json:"confirm_timeout"`
		Instances      []string `json:"instances"`
		Comment        string   `json:"comment"`
		Reference      string   `json:"reference"`
	}
	_ = c.Bind(&req)
	// One change at a time: a pending one is confirmed or rolled back
	// first.
	if deps, err := s.settlePending(c.Request().Context()); err != nil {
		return err
	} else if len(deps) > 0 {
		return errJSON(c, http.StatusConflict, errPending.Error())
	}
	only, err := s.chosenScope(currentAccess(c), req.Instances, false)
	if err != nil {
		return writeError(c, err)
	}
	if only != nil && len(only) == 0 {
		return errJSON(c, http.StatusForbidden, "you are not an admin of any virtual firewall")
	}
	t, err := s.tree()
	if err != nil {
		return err
	}
	tree, err := t.store.Prepare(c.Request().Context(), "")
	var dve *datastore.ValidationError
	switch {
	case errors.As(err, &dve):
		problems := make([]string, len(dve.Problems))
		for i, p := range dve.Problems {
			problems[i] = p.Error()
		}
		return problemsResponse(c, &fwconfig.ValidationError{Problems: problems})
	case err != nil:
		return errJSON(c, http.StatusConflict, err.Error())
	}
	res, err := s.deploy(c.Request().Context(), currentUser(c).Username,
		commitNote{strings.TrimSpace(req.Comment), strings.TrimSpace(req.Reference)}, req.ConfirmTimeout, only, tree)
	var ve *fwconfig.ValidationError
	switch {
	case errors.As(err, &ve):
		return problemsResponse(c, err)
	case errors.Is(err, errPending), errors.Is(err, errNICFrozen):
		return errJSON(c, http.StatusConflict, err.Error())
	case err != nil && res != nil:
		return c.JSON(http.StatusBadGateway, map[string]any{"error": err.Error(), "commit": res})
	case err != nil:
		return agentError(c, err)
	}
	res.Replication = s.awaitReplica(c.Request().Context(), replicaWait)
	if w := res.Replication.warning(); w != "" {
		warn(c, []error{errors.New(w)})
	}
	return c.JSON(http.StatusOK, res)
}

// handleDeployChanges tells whether the candidate differs from what is
// deployed, for the "uncommitted changes" banner.
func (s *Server) handleDeployChanges(c *echo.Context) error {
	resp := struct {
		Changed  bool `json:"changed"`
		Deployed bool `json:"deployed"`
		Problems int  `json:"problems"`
		// CommitComment: a commit asks for a comment and a reference.
		CommitComment bool `json:"commit_comment"`
	}{}
	if st, err := s.settings(); err == nil {
		resp.CommitComment = st.CommitComment
	}
	live, err := s.liveCommit()
	if err != nil {
		return err
	}
	resp.Deployed = live > 0
	if a := currentAccess(c); !a.readsAll() {
		names := a.readableNames()
		in, err := s.candidateInput(c.Request().Context())
		if err != nil {
			return err
		}
		resp.Changed, resp.Problems, err = s.instanceChanges(in, names)
		if err != nil {
			return err
		}
		return c.JSON(http.StatusOK, resp)
	}
	fws, err := s.firewalls()
	if err != nil {
		return err
	}
	in, err := s.candidateInput(c.Request().Context())
	if err != nil {
		return err
	}
	for _, fw := range fws {
		changed, problems, err := s.firewallChanged(in, fw.ID)
		if err != nil {
			return err
		}
		resp.Changed = resp.Changed || changed
		resp.Problems += problems
	}
	if !resp.Changed {
		// What no firewall's document holds (notifications, mail servers,
		// certificate authorities) is portitor-config's alone: a change
		// there is uncommitted too.
		t, err := s.tree()
		if err != nil {
			return err
		}
		ctx := c.Request().Context()
		cand, err := t.store.Candidate(ctx)
		if err != nil {
			return err
		}
		run, err := t.store.Running(ctx)
		if err != nil {
			return err
		}
		resp.Changed = !datastore.Equal(run, cand)
	}
	return c.JSON(http.StatusOK, resp)
}

// firewallChanged tells whether the candidate builds another document for
// the firewall than it runs, and how many problems it has.
func (s *Server) firewallChanged(in builder.Input, firewallID uint) (bool, int, error) {
	live, err := s.liveDeployment(firewallID)
	if err != nil {
		return false, 0, err
	}
	doc, err := builder.BuildFirewall(in, 0, firewallID)
	var ve *fwconfig.ValidationError
	switch {
	case errors.As(err, &ve):
		// What is deployed was valid, so this is a change.
		return true, len(ve.Problems), nil
	case err != nil:
		return false, 0, err
	case live == nil:
		return true, 0, nil
	case live.DocHash != "":
		return live.DocHash != docHash(*doc), 0, nil
	}
	// Older rows only have the redacted document, so key changes go
	// unnoticed there.
	var old fwconfig.Document
	if json.Unmarshal([]byte(live.Document), &old) != nil {
		return true, 0, nil
	}
	return docHash(old) != docHash(doc.Redacted()), 0, nil
}

func (s *Server) handleDeployConfirm(c *echo.Context) error {
	deps, err := s.pendingDeployments()
	if err != nil {
		return err
	}
	if len(deps) == 0 {
		return errJSON(c, http.StatusConflict, "no change is waiting for confirmation")
	}
	for i := range deps {
		if !s.mayFinish(currentAccess(c), &deps[i]) {
			return errJSON(c, http.StatusForbidden, "this change deployed virtual firewalls you are not an admin of")
		}
	}
	errs, _ := s.finishPending(c.Request().Context(), deps, true, currentUser(c).Username)
	if len(errs) > 0 {
		return c.JSON(http.StatusBadGateway, map[string]any{"error": strings.Join(errs, "; ")})
	}
	s.dropStaleRoles(c.Request().Context())
	return c.JSON(http.StatusOK, map[string]any{"commit": deps[0].CommitID, "deployments": deps})
}

func (s *Server) handleDeployRollback(c *echo.Context) error {
	deps, err := s.pendingDeployments()
	if err != nil {
		return err
	}
	if len(deps) == 0 {
		return errJSON(c, http.StatusConflict, "no change is waiting for confirmation")
	}
	for i := range deps {
		if !s.mayFinish(currentAccess(c), &deps[i]) {
			return errJSON(c, http.StatusForbidden, "only a global admin rolls back a change of virtual firewalls you are not an admin of")
		}
	}
	errs, done := s.finishPending(c.Request().Context(), deps, false, currentUser(c).Username)
	results := map[string]*agentapi.ApplyResult{}
	for _, name := range done {
		results[name] = &agentapi.ApplyResult{RolledBack: true}
	}
	if len(errs) > 0 {
		return c.JSON(http.StatusBadGateway, map[string]any{"error": strings.Join(errs, "; ")})
	}
	return c.JSON(http.StatusOK, map[string]any{"commit": deps[0].CommitID, "results": results})
}

// firewallName prefixes an error with its firewall's name, when known.
func firewallName(fw *models.Firewall) string {
	if fw == nil {
		return ""
	}
	return "firewall " + fw.Name + ": "
}

// firewallStatus is one firewall's agent in the merged status.
type firewallStatus struct {
	ID         uint   `json:"id"`
	Name       string `json:"name"`
	Hostname   string `json:"hostname,omitempty"`
	Version    string `json:"version,omitempty"`
	Generation int64  `json:"generation"`
	Error      string `json:"error,omitempty"`
	// VersionMismatch says how the agent's version differs from
	// portitor-config's; empty when they match.
	VersionMismatch string                  `json:"version_mismatch,omitempty"`
	Pending         *agentapi.PendingStatus `json:"pending,omitempty"`
	HA              *agentapi.HAStatus      `json:"ha,omitempty"`
	// Host is the firewall's memory, disks and CPU (the whole host: a
	// global reader's only).
	Host *agentapi.HostStatus `json:"host,omitempty"`
	// Local marks the firewall this portitor-config runs on, on a replica
	// only: its virtual firewalls are the primary's, but its host is its own.
	Local bool `json:"local,omitempty"`
}

// handleAgentStatus merges the firewalls' agent status: their instances,
// leases, NICs and the like together. Pending is the commit waiting for
// confirmation, by its number, with the earliest deadline. With one
// firewall an unreachable agent is an error; with several it is that
// firewall's Error.
func (s *Server) handleAgentStatus(c *echo.Context) error {
	fws, err := s.firewalls()
	if err != nil {
		return err
	}
	var merged *agentapi.Status
	replica := s.isReplica()
	sync := &nicSync{Imported: []string{}, Missing: []missingNIC{}, Problems: []string{}}
	statuses := []firewallStatus{}
	var mismatch string
	var localID uint
	haSts := map[uint]*agentapi.HAStatus{}
	if replica {
		if lf, err := s.localFirewall(c.Request().Context()); err == nil {
			localID = lf.ID
		}
	}
	for _, fw := range fws {
		fs := firewallStatus{ID: fw.ID, Name: fw.Name, Local: localID != 0 && fw.ID == localID}
		st, err := s.firewallStatus(c.Request().Context(), &fw)
		if err != nil {
			if len(fws) == 1 {
				return agentError(c, err)
			}
			fs.Error = err.Error()
			statuses = append(statuses, fs)
			continue
		}
		fs.Hostname, fs.Version, fs.Generation, fs.Pending = st.Hostname, st.Version, st.Generation, st.Pending
		if st.HA != nil && st.HA.Node != "" {
			fs.HA = st.HA
			haSts[fw.ID] = st.HA
		}
		fs.Host = st.Host
		fs.VersionMismatch = buildinfo.Mismatch(st.Version)
		if mismatch == "" {
			mismatch = fs.VersionMismatch
		}
		statuses = append(statuses, fs)
		merged = mergeStatus(merged, st, fw.Name, len(fws) > 1)
		// A replica's configuration is the primary's copy.
		if replica {
			continue
		}
		fwSync, err := s.syncNICs(fw.ID, st.NICs)
		if err != nil {
			return err
		}
		sync.Imported = append(sync.Imported, fwSync.Imported...)
		sync.Missing = append(sync.Missing, fwSync.Missing...)
		sync.Problems = append(sync.Problems, fwSync.Problems...)
	}
	if merged == nil {
		merged = &agentapi.Status{}
		for _, fs := range statuses {
			merged.LastError = joinNonEmpty(merged.LastError, fs.Name+": "+fs.Error)
		}
	}
	merged.Pending, merged.Host = nil, nil
	if deps, err := s.pendingDeployments(); err != nil {
		return err
	} else if len(deps) > 0 {
		for _, fs := range statuses {
			if fs.Pending != nil && (merged.Pending == nil || fs.Pending.Deadline.Before(merged.Pending.Deadline)) {
				merged.Pending = &agentapi.PendingStatus{Generation: deps[0].CommitID, Deadline: fs.Pending.Deadline}
			}
		}
	}
	if merged.Generation, err = s.liveCommit(); err != nil {
		return err
	}
	names, err := s.readableInstanceNames(c)
	if err != nil {
		return err
	}
	var pairs []haPairSummary
	if names == nil {
		pairs = s.haPairs(c.Request().Context(), fws, haSts)
	} else {
		filterStatus(merged, names)
		sync = nil
		for i := range statuses {
			statuses[i].Hostname, statuses[i].Version, statuses[i].Error, statuses[i].HA, statuses[i].Host = "", "", "", nil, nil
		}
	}
	return c.JSON(http.StatusOK, struct {
		*agentapi.Status
		NICSync         *nicSync         `json:"nic_sync"`
		VersionMismatch string           `json:"version_mismatch,omitempty"`
		Firewalls       []firewallStatus `json:"firewalls"`
		HAPairs         []haPairSummary  `json:"ha_pairs,omitempty"`
	}{merged, sync, mismatch, statuses, pairs})
}

// firewallStatus asks the firewall's agent for its status, and settles
// its pending deployment when the agent no longer holds it.
func (s *Server) firewallStatus(ctx context.Context, fw *models.Firewall) (*agentapi.Status, error) {
	a, err := s.newAgent(fw)
	if err != nil {
		return nil, bad(err.Error())
	}
	st, err := a.Status(ctx)
	if err != nil {
		return nil, err
	}
	// A pending deployment that the agent no longer holds was either
	// confirmed elsewhere (the portitor CLI) or rolled back, on timeout or
	// by the CLI.
	if dep, _ := s.latestDeployment(fw.ID); dep != nil && dep.Status == "pending" && st.Pending == nil {
		if st.Generation == dep.Generation {
			dep.Status, dep.Message = "confirmed", "confirmed"
		} else {
			dep.Status, dep.Message = "rolled_back", fmt.Sprintf("rolled back on the firewall or not confirmed in time; agent restored generation %d", st.Generation)
		}
		_ = s.rec.UpdateDeployment(dep)
	}
	return st, nil
}

// mergeStatus adds a firewall's status to the merged one. Firewall-wide
// errors are named by their firewall when there are several.
func mergeStatus(into, st *agentapi.Status, name string, several bool) *agentapi.Status {
	if several && st.LastError != "" {
		st.LastError = name + ": " + st.LastError
	}
	if into == nil {
		return st
	}
	into.Instances = append(into.Instances, st.Instances...)
	into.DHCPLeases = append(into.DHCPLeases, st.DHCPLeases...)
	into.DynDNS = append(into.DynDNS, st.DynDNS...)
	into.TunnelBroker = append(into.TunnelBroker, st.TunnelBroker...)
	into.Certificates = append(into.Certificates, st.Certificates...)
	into.ACMEProxy = append(into.ACMEProxy, st.ACMEProxy...)
	into.IPLists = append(into.IPLists, st.IPLists...)
	into.DNSBlocklists = append(into.DNSBlocklists, st.DNSBlocklists...)
	into.Tasks = append(into.Tasks, st.Tasks...)
	into.NICs = append(into.NICs, st.NICs...)
	for _, p := range st.Programs {
		if !slices.Contains(into.Programs, p) {
			into.Programs = append(into.Programs, p)
		}
	}
	into.LastError = joinNonEmpty(into.LastError, st.LastError)
	into.DryRun = into.DryRun || st.DryRun
	if st.LastApply != nil && (into.LastApply == nil || st.LastApply.After(*into.LastApply)) {
		into.LastApply = st.LastApply
	}
	return into
}

func joinNonEmpty(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// firewallDocs builds each firewall's document for a check or preview,
// leaving out the firewalls only names nothing on. Problems come back as
// one *fwconfig.ValidationError alongside the documents.
func (s *Server) firewallDocs(ctx context.Context, only map[string]bool) ([]models.Firewall, []*fwconfig.Document, error) {
	in, err := s.candidateInput(ctx)
	if err != nil {
		return nil, nil, err
	}
	return s.firewallDocsOf(in, only)
}

// firewallDocsOf is firewallDocs of the tree in.
func (s *Server) firewallDocsOf(in builder.Input, only map[string]bool) ([]models.Firewall, []*fwconfig.Document, error) {
	all, err := s.firewalls()
	if err != nil {
		return nil, nil, err
	}
	var fws []models.Firewall
	var docs []*fwconfig.Document
	var problems []string
	for _, fw := range all {
		doc, err := s.buildDoc(in, &fw, fw.Generation+1, only)
		var ve *fwconfig.ValidationError
		switch {
		case errors.As(err, &ve):
			for _, p := range ve.Problems {
				problems = append(problems, firewallProblem(all, fw, p))
			}
		case err != nil:
			return nil, nil, err
		}
		if doc != nil {
			fws, docs = append(fws, fw), append(docs, doc)
		}
	}
	if len(problems) > 0 {
		return fws, docs, &fwconfig.ValidationError{Problems: problems}
	}
	return fws, docs, nil
}

func (s *Server) handleDeployCheck(c *echo.Context) error {
	st, err := s.settings()
	if err != nil {
		return err
	}
	var names []string
	if q := c.QueryParam("instances"); q != "" {
		names = strings.Split(q, ",")
	}
	only, err := s.chosenScope(currentAccess(c), names, true)
	if err != nil {
		return writeError(c, err)
	}
	_, docs, err := s.firewallDocs(c.Request().Context(), only)
	problems := []string{}
	var ve *fwconfig.ValidationError
	var br *badRequest
	switch {
	case errors.As(err, &ve):
		problems = ve.Problems
	case errors.As(err, &br):
		problems = []string{br.msg}
	case errors.Is(err, errForbidden):
		problems = []string{"you are not an admin of any virtual firewall"}
	case err != nil:
		return err
	}
	counts := map[string]int{"instances": 0, "links": 0}
	for _, doc := range docs {
		counts["links"] += len(doc.Links)
		for _, in := range doc.Instances {
			if only != nil && !only[in.Name] {
				continue
			}
			counts["instances"]++
			counts["interfaces"] += len(in.Interfaces)
			for _, r := range in.Rules {
				if r.Kind != fwconfig.RuleKindComment {
					counts["rules"]++
				}
			}
			counts["nat"] += len(in.NAT)
		}
	}
	if only != nil {
		delete(counts, "links")
	}
	return c.JSON(http.StatusOK, map[string]any{"problems": problems, "counts": counts, "generation": st.LastCommit})
}

// handleDeployPreview renders what a commit would write. With several
// firewalls each file's path starts with its firewall's name ("fw2:/etc/...").
func (s *Server) handleDeployPreview(c *echo.Context) error {
	var req struct {
		Instances []string `json:"instances"`
	}
	_ = c.Bind(&req)
	only, err := s.chosenScope(currentAccess(c), req.Instances, true)
	if err != nil {
		return writeError(c, err)
	}
	fws, docs, err := s.firewallDocs(c.Request().Context(), only)
	if err != nil {
		return problemsResponse(c, err)
	}
	all := &agentapi.RenderResult{Files: []render.File{}, Current: []render.File{}, Rulesets: map[string]string{}}
	for i, fw := range fws {
		a, err := s.newAgent(&fw)
		if err != nil {
			return agentError(c, bad(fmt.Sprintf("firewall %s: %v", fw.Name, err)))
		}
		res, err := a.Render(c.Request().Context(), *docs[i])
		if err != nil {
			return agentError(c, fmt.Errorf("firewall %s: %w", fw.Name, err))
		}
		if only != nil {
			res.Files, res.Current = filterFiles(res.Files, only), filterFiles(res.Current, only)
		}
		prefix := ""
		if len(fws) > 1 {
			prefix = fw.Name + ":"
		}
		for _, f := range res.Files {
			f.Path = prefix + f.Path
			all.Files = append(all.Files, f)
		}
		for _, f := range res.Current {
			f.Path = prefix + f.Path
			all.Current = append(all.Current, f)
		}
		for in, p := range res.Rulesets {
			all.Rulesets[in] = prefix + p
		}
	}
	return c.JSON(http.StatusOK, all)
}

// handleExportNftables downloads one virtual firewall's nftables ruleset as
// the agent renders it: the live one (from=live) or the one a commit would
// load (the default). It is Portitor's output, auto rules included.
func (s *Server) handleExportNftables(c *echo.Context) error {
	name := c.QueryParam("instance")
	if name == "" {
		return errJSON(c, http.StatusBadRequest, "instance is required")
	}
	live := c.QueryParam("from") == "live"
	acc := currentAccess(c)
	only, err := s.chosenScope(acc, []string{name}, true)
	if err != nil {
		return writeError(c, err)
	}
	// A global admin's is the firewall's whole document, as a commit
	// builds it (the host is no virtual firewall a partial one could hold);
	// an instance admin's merges their instance into the live one.
	if acc.isAdmin() {
		only = nil
	}
	a, fw, err := s.instanceAgent(name)
	if err != nil {
		return agentError(c, err)
	}
	in, err := s.candidateInput(c.Request().Context())
	if err != nil {
		return err
	}
	doc, err := s.buildDoc(in, fw, fw.Generation+1, only)
	if err != nil {
		return problemsResponse(c, err)
	}
	if doc == nil {
		return errJSON(c, http.StatusNotFound, "no nftables ruleset for "+name)
	}
	res, err := a.Render(c.Request().Context(), *doc)
	if err != nil {
		return agentError(c, err)
	}
	files := res.Files
	if live {
		files = res.Current
	}
	path := res.Rulesets[name]
	i := slices.IndexFunc(files, func(f render.File) bool { return path != "" && f.Path == path })
	if i < 0 {
		return errJSON(c, http.StatusNotFound, "no nftables ruleset for "+name)
	}
	h := c.Response().Header()
	h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name+".nft"))
	return c.Blob(http.StatusOK, "text/plain; charset=utf-8", []byte(files[i].Content))
}

// haPeerOf is the id of the firewall's HA peer, or 0.
// instancesOn are the names of the instances of the tree on the firewall
// named fw: all of them on the configuration's firewall (the one that is
// no cluster secondary), none elsewhere.
func instancesOn(t *datastore.Tree, fw string) []string {
	if f := t.Root.EntryAt("system/firewall", []string{fw}); f == nil || f.Leaf("cluster-primary") != "" {
		return nil
	}
	var out []string
	for _, in := range t.Root.Lists[datastore.VFList] {
		out = append(out, in.Leaves["name"])
	}
	return out
}

// mergeRunning is running with the instances in only (and their
// shared objects) as the tree has them: what runs after a commit of
// those instances alone.
func (s *Server) mergeRunning(ctx context.Context, tree *datastore.Tree, only map[string]bool) (*datastore.Tree, error) {
	t, err := s.tree()
	if err != nil {
		return nil, err
	}
	run, err := t.store.Running(ctx)
	if err != nil {
		return nil, err
	}
	out := run.Clone()
	root := out.Root
	var kept []*datastore.Node
	for _, in := range root.Lists["virtual-firewall"] {
		if !only[in.Leaves["name"]] {
			kept = append(kept, in)
		}
	}
	for _, in := range tree.Root.Lists["virtual-firewall"] {
		if only[in.Leaves["name"]] {
			kept = append(kept, in.Clone(root))
		}
	}
	slices.SortFunc(kept, func(a, b *datastore.Node) int { return datastore.CompareKeys(a.Keys(), b.Keys()) })
	root.Lists["virtual-firewall"] = kept
	return out, nil
}

// candidateInput is the builder's input from the candidate.
func (s *Server) candidateInput(ctx context.Context) (builder.Input, error) {
	t, err := s.tree()
	if err != nil {
		return builder.Input{}, err
	}
	cand, err := t.store.Candidate(ctx)
	if err != nil {
		return builder.Input{}, err
	}
	return builder.Input{Rec: s.rec, Tree: cand}, nil
}

func haPeerOf(fws []models.Firewall, fw models.Firewall) uint {
	if fw.HAPrimaryID != nil {
		return *fw.HAPrimaryID
	}
	for _, f := range fws {
		if f.HAPrimaryID != nil && *f.HAPrimaryID == fw.ID {
			return f.ID
		}
	}
	return 0
}

// answers tells whether the firewall's agent answers.
func (s *Server) answers(ctx context.Context, fws []models.Firewall, id uint) bool {
	for _, f := range fws {
		if f.ID == id {
			a, err := s.newAgent(&f)
			if err != nil {
				return false
			}
			_, err = a.Status(ctx)
			return err == nil
		}
	}
	return false
}

func joinLog(lines []string) string { return strings.Join(lines, "\n") }

// finishTarget confirms (or rolls back) a target of this commit.
func (s *Server) finishTarget(ctx context.Context, t *commitTarget, confirm bool) error {
	if confirm {
		return t.a.Confirm(ctx, t.dep.Generation)
	}
	_, err := t.a.Rollback(ctx)
	return err
}

// finishPending confirms (or rolls back) each pending deployment, noting it
// in the history as done by the user. It goes on after a failure; errs are
// the failures, named by firewall, and done the firewalls that finished.
func (s *Server) finishPending(ctx context.Context, deps []models.Deployment, confirm bool, username string) (errs, done []string) {
	for i := range deps {
		dep := &deps[i]
		fw, err := s.finishDeployment(ctx, dep, confirm)
		if err != nil {
			errs = append(errs, firewallName(fw)+err.Error())
			continue
		}
		if confirm {
			dep.Status, dep.Message = "confirmed", "confirmed by "+username
		} else {
			dep.Status, dep.Message = "rolled_back", "rolled back by "+username
		}
		_ = s.rec.UpdateDeployment(dep)
		done = append(done, fw.Name)
	}
	s.notifyReplica()
	return errs, done
}

// finishDeployment confirms (or rolls back) a pending deployment.
func (s *Server) finishDeployment(ctx context.Context, dep *models.Deployment, confirm bool) (*models.Firewall, error) {
	fw, err := s.rec.Firewall(dep.FirewallID)
	if err != nil {
		return nil, err
	}
	a, err := s.newAgent(fw)
	if err != nil {
		return fw, bad(err.Error())
	}
	return fw, s.finishTarget(ctx, &commitTarget{fw: *fw, a: a, dep: *dep}, confirm)
}

// commitFailed records a commit that reached the agents and failed.
func (s *Server) commitFailed(user string, err error) {
	s.event(agentapi.EventPost{Kind: "commit.failed", Message: "A commit by " + user + " failed: " + err.Error(),
		Action: "raise", User: user})
}
