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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v5"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/cron"
	"github.com/abundo/portitor/models"
)

// Maintenance runs: the firewall's Debian packages upgraded, the newest
// Portitor bug fix release installed and the host rebooted, on Settings'
// schedule (maintenance-*) or by the firewall's upgrade action. In a
// firewall cluster one host at a time: the standby first; the other hands
// over before its turn, once the cluster can fail over again; the host
// active before is made active again at the end.
//
// portitor-config drives a run through the agents' update jobs (GET
// /v1/system, POST /v1/system/jobs, POST /v1/system/reboot), one step at a
// time, each kept in records (maintenance.json) before it is taken, since
// one of the hosts it reboots or updates is usually its own: after the
// restart it goes on where it was. The cluster's primary runs it; a
// replica never does.

// Run states.
const (
	maintRunning   = "running"
	maintSucceeded = "succeeded"
	maintFailed    = "failed"
)

// A host's phases, in order.
const (
	phasePending  = "pending"
	phaseCheck    = "check"    // apt-get update and the Portitor releases
	phaseHandover = "handover" // the active host hands over to the other
	phaseUpgrade  = "upgrade"  // the Debian packages
	phaseUpdate   = "update"   // the Portitor bug fix release
	phaseReboot   = "reboot"
	phaseSettle   = "settle" // the agent answers, the cluster can fail over
	phaseDone     = "done"
	phaseFailed   = "failed"
)

// phaseTimeout bounds each phase; a run stops when one passes it.
var phaseTimeout = map[string]time.Duration{
	phaseCheck:    15 * time.Minute,
	phaseHandover: 10 * time.Minute,
	phaseUpgrade:  90 * time.Minute,
	phaseUpdate:   30 * time.Minute,
	phaseReboot:   20 * time.Minute,
	phaseSettle:   15 * time.Minute,
	phaseDone:     10 * time.Minute, // the switch back, after the last host
}

// switchBackWait leaves the switch back to the cluster's own preempt at
// first (the primary back and healthy for 30 s, agent haPreemptHold).
var switchBackWait = 90 * time.Second

// maintPoll is how often a running run looks at its step.
var maintPoll = 5 * time.Second

// maintLogMax bounds a run's log.
const maintLogMax = 200

// maintPair is what a run needs to know of the cluster.
type maintPair struct {
	Active string
	Ready  bool
	Why    string // the failing checks, when not ready
}

// maintOps is what a run does; the Server's (serverMaint), a fake in
// tests.
type maintOps interface {
	system(ctx context.Context, fw uint) (*agentapi.SystemStatus, error)
	startJob(ctx context.Context, fw uint, req agentapi.SystemJobRequest) error
	reboot(ctx context.Context, fw uint) error
	// pair is the cluster's state; only asked of a run with two hosts.
	pair(ctx context.Context) (maintPair, error)
	// switchOver makes to active, from the active host from.
	switchOver(ctx context.Context, from, to uint) error
	save(run *models.MaintenanceRun) error
	now() time.Time
}

// maintenance is the Server's runner state.
type maintenance struct {
	mu   sync.Mutex
	wake chan struct{}
}

func (m *maintenance) signal() {
	m.mu.Lock()
	if m.wake == nil {
		m.wake = make(chan struct{}, 1)
	}
	w := m.wake
	m.mu.Unlock()
	select {
	case w <- struct{}{}:
	default:
	}
}

func (m *maintenance) wakeup() chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wake == nil {
		m.wake = make(chan struct{}, 1)
	}
	return m.wake
}

func init() {
	registerAction("/system/firewall", "upgrade", startUpgrade)
	registerAction("/system/firewall", "upgrade-status", upgradeStatus)
}

// logf adds a line to the run's log, and to portitor-config's.
func logf(run *models.MaintenanceRun, now time.Time, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	slog.Info("maintenance: " + msg)
	run.Log = append(run.Log, models.MaintenanceEvent{Time: now, Message: msg})
	if len(run.Log) > maintLogMax {
		run.Log = run.Log[len(run.Log)-maintLogMax:]
	}
}

// enter starts a host's next phase.
func enter(h *models.MaintenanceHost, phase string, now time.Time) {
	h.Phase, h.Started, h.Since = phase, false, now
}

func fail(run *models.MaintenanceRun, now time.Time, format string, args ...any) {
	run.Error = fmt.Sprintf(format, args...)
	run.State = maintFailed
	run.Finished = &now
	if run.Host < len(run.Hosts) {
		run.Hosts[run.Host].Phase = phaseFailed
	}
	logf(run, now, "stopped: %s", run.Error)
}

// jobOf is the system status's job of that name, nil when there is none.
func jobOf(st *agentapi.SystemStatus, name string) *agentapi.SystemJob {
	for i := range st.Jobs {
		if st.Jobs[i].Name == name {
			return &st.Jobs[i]
		}
	}
	return nil
}

// lastLine is the end of a job's output, for a message.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// errBusyJob tells that the agent already runs a job: one a resumed run
// started before it could note it.
func errBusyJob(err error) bool {
	return err != nil && strings.Contains(err.Error(), "is running")
}

// maintStep takes the run one step on (its log lines stamped when they
// are written: an agent's answer may take long, a reboot's up to its
// restart); it saves the run itself only
// before a step it might not come back from (a reboot). The caller saves
// after each step and waits maintPoll unless more says to go on at once.
func maintStep(ctx context.Context, ops maintOps, run *models.MaintenanceRun) (more bool) {
	now := ops.now()
	if run.State != maintRunning {
		return false
	}
	if run.Host >= len(run.Hosts) {
		return switchBack(ctx, ops, run, now)
	}
	h := &run.Hosts[run.Host]
	if d, ok := phaseTimeout[h.Phase]; ok && !h.Since.IsZero() && now.Sub(h.Since) > d {
		fail(run, ops.now(), "%s: %s did not finish within %s", h.Name, h.Phase, d)
		return false
	}
	cluster := len(run.Hosts) > 1
	switch h.Phase {
	case phasePending:
		logf(run, ops.now(), "%s: starting", h.Name)
		enter(h, phaseCheck, ops.now())
		return true

	case phaseCheck:
		if !h.Started {
			if err := ops.startJob(ctx, h.FirewallID, agentapi.SystemJobRequest{Job: agentapi.JobCheck}); err != nil && !errBusyJob(err) {
				return false // the agent may be starting; the timeout tells
			}
			h.Started = true
			return false
		}
		st, err := ops.system(ctx, h.FirewallID)
		if err != nil {
			return false
		}
		job := jobOf(st, agentapi.JobCheck)
		switch {
		case job == nil: // the agent restarted meanwhile
			h.Started = false
			return false
		case job.State == agentapi.JobRunning:
			return false
		case job.State == agentapi.JobFailed:
			logf(run, ops.now(), "%s: the update check failed (%s); going on, the upgrade refreshes the package lists itself", h.Name, lastLine(job.Output))
		}
		h.Release = ""
		if run.Releases == "patch" {
			switch {
			case st.Releases == nil:
				logf(run, ops.now(), "%s: no Portitor releases known (%s)", h.Name, st.ReleasesError)
			default:
				h.Release = patchRelease(st.Releases)
			}
		}
		what := fmt.Sprintf("%d package upgrades", len(st.Packages))
		if h.Release != "" {
			what += ", Portitor " + h.Release
		}
		logf(run, ops.now(), "%s: %s", h.Name, what)
		enter(h, phaseHandover, ops.now())
		return true

	case phaseHandover:
		if !cluster {
			enter(h, phaseUpgrade, ops.now())
			return true
		}
		p, err := ops.pair(ctx)
		if err != nil || p.Active == "" {
			return false
		}
		if p.Active != h.Name {
			enter(h, phaseUpgrade, ops.now())
			return true
		}
		if !p.Ready {
			return false // until it can, or the timeout
		}
		other := run.Hosts[1-run.Host]
		if err := ops.switchOver(ctx, h.FirewallID, other.FirewallID); err != nil {
			logf(run, ops.now(), "%s: handing over to %s: %v", h.Name, other.Name, err)
			return false
		}
		logf(run, ops.now(), "%s handed over to %s", h.Name, other.Name)
		enter(h, phaseUpgrade, ops.now())
		return true

	case phaseUpgrade:
		if !h.Started {
			st, err := ops.system(ctx, h.FirewallID)
			if err != nil {
				return false
			}
			if len(st.Packages) == 0 {
				enter(h, phaseUpdate, ops.now())
				return true
			}
			if err := ops.startJob(ctx, h.FirewallID, agentapi.SystemJobRequest{Job: agentapi.JobUpgrade}); err != nil && !errBusyJob(err) {
				fail(run, ops.now(), "%s: starting the Debian upgrade: %v", h.Name, err)
				return false
			}
			h.Started = true
			logf(run, ops.now(), "%s: upgrading %d Debian packages", h.Name, len(st.Packages))
			return false
		}
		st, err := ops.system(ctx, h.FirewallID)
		if err != nil {
			return false
		}
		switch job := jobOf(st, agentapi.JobUpgrade); {
		case job == nil || job.State == agentapi.JobRunning:
			return false
		case job.State == agentapi.JobFailed:
			fail(run, ops.now(), "%s: the Debian upgrade failed: %s", h.Name, lastLine(job.Output))
			return false
		}
		logf(run, ops.now(), "%s: Debian packages upgraded", h.Name)
		enter(h, phaseUpdate, ops.now())
		return true

	case phaseUpdate:
		if h.Release == "" {
			enter(h, phaseReboot, ops.now())
			return true
		}
		if !h.Started {
			if err := ops.startJob(ctx, h.FirewallID, agentapi.SystemJobRequest{Job: agentapi.JobUpdate, Release: h.Release}); err != nil && !errBusyJob(err) {
				fail(run, ops.now(), "%s: starting the Portitor update: %v", h.Name, err)
				return false
			}
			h.Started = true
			logf(run, ops.now(), "%s: installing Portitor %s", h.Name, h.Release)
			return false
		}
		// The agent (and the host's portitor-config, perhaps this one)
		// restarts on the way: no answer is waited out.
		st, err := ops.system(ctx, h.FirewallID)
		if err != nil {
			return false
		}
		switch job := jobOf(st, agentapi.JobUpdate); {
		case job == nil || job.State == agentapi.JobRunning:
			return false
		case job.State == agentapi.JobFailed:
			fail(run, ops.now(), "%s: the Portitor update to %s failed (the previous release was put back): %s", h.Name, h.Release, lastLine(job.Output))
			return false
		}
		logf(run, ops.now(), "%s: Portitor %s installed", h.Name, h.Release)
		enter(h, phaseReboot, ops.now())
		return true

	case phaseReboot:
		st, err := ops.system(ctx, h.FirewallID)
		if err != nil {
			return false
		}
		if !h.Started {
			need := run.Reboot == "always" || (run.Reboot == "if-required" && st.RebootRequired)
			if !need {
				enter(h, phaseSettle, ops.now())
				return true
			}
			h.BootTime, h.Started = st.BootTime, true
			logf(run, ops.now(), "%s: rebooting", h.Name)
			// Kept before the reboot: it may be this host's.
			if err := ops.save(run); err != nil {
				fail(run, ops.now(), "saving the run: %v", err)
				return false
			}
			if err := ops.reboot(ctx, h.FirewallID); err != nil {
				fail(run, ops.now(), "%s: reboot: %v", h.Name, err)
			}
			return false
		}
		if !rebooted(h.BootTime, st.BootTime) {
			return false // not down yet
		}
		logf(run, ops.now(), "%s is back", h.Name)
		enter(h, phaseSettle, ops.now())
		return true

	case phaseSettle:
		if _, err := ops.system(ctx, h.FirewallID); err != nil {
			return false
		}
		if cluster {
			p, err := ops.pair(ctx)
			if err != nil || !p.Ready {
				return false
			}
		}
		logf(run, ops.now(), "%s: done", h.Name)
		enter(h, phaseDone, ops.now())
		run.Host++
		return true
	}
	fail(run, ops.now(), "%s: unknown phase %q", h.Name, h.Phase)
	return false
}

// bootJitter is how far a host's boot time moves without a reboot: the
// kernel's btime (/proc/stat) is the clock less the uptime, and moves by a
// second or so as the clock is adjusted.
const bootJitter = 5 * time.Second

// rebooted tells whether the boot time now is a later boot's than before.
func rebooted(before, now *time.Time) bool {
	if now == nil {
		return false
	}
	return before == nil || now.After(before.Add(bootJitter))
}

// switchBack ends a run: in a cluster, the host active before is made
// active again (by its preempt, or else here).
func switchBack(ctx context.Context, ops maintOps, run *models.MaintenanceRun, now time.Time) bool {
	done := func() bool {
		run.State, run.Finished = maintSucceeded, &now
		logf(run, ops.now(), "finished")
		return false
	}
	if run.Active == "" || len(run.Hosts) < 2 {
		return done()
	}
	last := run.Hosts[len(run.Hosts)-1]
	if now.Sub(last.Since) > phaseTimeout[phaseDone] {
		fail(run, ops.now(), "%s was not made active again within %s: switch over by hand", run.Active, phaseTimeout[phaseDone])
		return false
	}
	p, err := ops.pair(ctx)
	if err != nil || p.Active == "" {
		return false
	}
	if p.Active == run.Active {
		return done()
	}
	if now.Sub(last.Since) < switchBackWait || !p.Ready {
		return false
	}
	i := slices.IndexFunc(run.Hosts, func(h models.MaintenanceHost) bool { return h.Name == run.Active })
	j := slices.IndexFunc(run.Hosts, func(h models.MaintenanceHost) bool { return h.Name == p.Active })
	if i < 0 || j < 0 {
		return done()
	}
	if err := ops.switchOver(ctx, run.Hosts[j].FirewallID, run.Hosts[i].FirewallID); err != nil {
		logf(run, ops.now(), "switching back to %s: %v", run.Active, err)
		return false
	}
	logf(run, ops.now(), "%s is active again", run.Active)
	return done()
}

// patchRelease is the newest bug fix release of the installed agent's
// (same major and minor, a higher patch), installable and not marked
// broken nor a prerelease; "" when there is none.
func patchRelease(r *agentapi.Releases) string {
	cur, ok := parseVersion(r.Installed["agent"])
	if !ok {
		return ""
	}
	best, bestV := "", cur
	for _, rel := range r.Releases {
		if rel.Prerelease || rel.Broken != "" || !rel.Installable {
			continue
		}
		v, ok := parseVersion(rel.Tag)
		if !ok || v[0] != cur[0] || v[1] != cur[1] || v[2] <= bestV[2] {
			continue
		}
		best, bestV = rel.Tag, v
	}
	return best
}

// parseVersion reads "v1.4.2" or "1.4.2"; a prerelease or build suffix
// (1.4.2-rc1) is not a release.
func parseVersion(s string) ([3]int, bool) {
	var v [3]int
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(s), "v"), ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// ----- the Server's side -----

// serverMaint is maintOps on the Server's agents.
type serverMaint struct{ s *Server }

func (o serverMaint) agent(id uint) (agentAPI, error) {
	fw, err := o.s.firewall(id)
	if err != nil {
		return nil, err
	}
	return o.s.newAgent(fw)
}

func (o serverMaint) system(ctx context.Context, fw uint) (*agentapi.SystemStatus, error) {
	a, err := o.agent(fw)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return a.System(ctx)
}

func (o serverMaint) startJob(ctx context.Context, fw uint, req agentapi.SystemJobRequest) error {
	a, err := o.agent(fw)
	if err != nil {
		return err
	}
	return a.StartSystemJob(ctx, req)
}

func (o serverMaint) reboot(ctx context.Context, fw uint) error {
	a, err := o.agent(fw)
	if err != nil {
		return err
	}
	return a.Reboot(ctx)
}

func (o serverMaint) pair(ctx context.Context) (maintPair, error) {
	prim, sec, err := o.s.maintFirewalls()
	if err != nil {
		return maintPair{}, err
	}
	if sec == nil {
		return maintPair{}, errors.New("not a firewall cluster")
	}
	p := o.s.checkedPair(ctx, prim, sec)
	return maintPair{Active: p.Active, Ready: p.FailoverReady, Why: failingChecks(p)}, nil
}

func (o serverMaint) switchOver(ctx context.Context, from, to uint) error {
	f, err := o.s.firewall(from)
	if err != nil {
		return err
	}
	t, err := o.s.firewall(to)
	if err != nil {
		return err
	}
	_, err = o.s.switchOver(ctx, f, t)
	return err
}

func (o serverMaint) save(run *models.MaintenanceRun) error { return o.s.rec.SetMaintenanceRun(run) }
func (o serverMaint) now() time.Time                        { return time.Now() }

func failingChecks(p haPairSummary) string {
	var why []string
	for _, ck := range p.Checks {
		if ck.Status == checkFail {
			why = append(why, ck.Message)
		}
	}
	return strings.Join(why, "; ")
}

// maintFirewalls are the configuration's firewall and its cluster
// secondary (nil for none).
func (s *Server) maintFirewalls() (prim, sec *models.Firewall, err error) {
	fws, err := s.firewalls()
	if err != nil {
		return nil, nil, err
	}
	i := slices.IndexFunc(fws, func(f models.Firewall) bool { return f.HAPrimaryID == nil })
	if i < 0 {
		return nil, nil, errors.New("no firewall")
	}
	prim = &fws[i]
	sec, err = s.secondaryOf(prim.ID)
	return prim, sec, err
}

// errMaint is a run that can't start, with why.
type errMaint struct{ msg string }

func (e errMaint) Error() string { return e.msg }

// startMaintenance makes a new run and wakes the runner; the run, or why
// none can start.
func (s *Server) startMaintenance(ctx context.Context, user, reboot, releases string) (*models.MaintenanceRun, error) {
	if s.isReplica() {
		return nil, errMaint{"this is the cluster secondary: start the run on the primary"}
	}
	run, err := s.newMaintenanceRun(ctx, user, reboot, releases)
	if err != nil {
		return nil, err
	}
	// Outside maint.mu: signal takes it too.
	s.maint.signal()
	return run, nil
}

// newMaintenanceRun checks that a run may start and stores it, under
// maint.mu so that two starts can't both pass the checks.
func (s *Server) newMaintenanceRun(ctx context.Context, user, reboot, releases string) (*models.MaintenanceRun, error) {
	s.maint.mu.Lock()
	defer s.maint.mu.Unlock()
	if old, err := s.rec.MaintenanceRun(); err != nil {
		return nil, err
	} else if old != nil && old.State == maintRunning {
		return nil, errMaint{"a maintenance run is going on"}
	}
	prim, sec, err := s.maintFirewalls()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	run := &models.MaintenanceRun{ID: now.Unix(), State: maintRunning, User: user, Started: now, Reboot: reboot, Releases: releases, Log: []models.MaintenanceEvent{}}
	hosts := []*models.Firewall{prim}
	if sec != nil {
		p := s.checkedPair(ctx, prim, sec)
		if !p.FailoverReady {
			return nil, errMaint{"the cluster can't fail over now: " + failingChecks(p)}
		}
		run.Active = p.Active
		hosts = []*models.Firewall{sec, prim} // the standby first
		if p.Active == sec.Name {
			hosts = []*models.Firewall{prim, sec}
		}
	}
	for _, fw := range hosts {
		a, err := s.newAgent(fw)
		if err != nil {
			return nil, err
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		st, err := a.Status(cctx)
		cancel()
		if err != nil {
			return nil, errMaint{fw.Name + "'s agent: " + err.Error()}
		}
		if st.Pending != nil {
			return nil, errMaint{fw.Name + " has a commit waiting for confirmation: confirm or roll it back first"}
		}
		run.Hosts = append(run.Hosts, models.MaintenanceHost{FirewallID: fw.ID, Name: fw.Name, Phase: phasePending, Since: now})
	}
	logf(run, now, "started by %s (reboot %s, releases %s)", user, reboot, releases)
	if err := s.rec.SetMaintenanceRun(run); err != nil {
		return nil, err
	}
	return run, nil
}

// runningSettings are the Settings of what runs (the live commit's).
func (s *Server) runningSettings(ctx context.Context) (*models.Settings, error) {
	t, err := s.tree()
	if err != nil {
		return nil, err
	}
	tree, err := t.store.Running(ctx)
	if err != nil {
		return nil, err
	}
	return s.settingsOf(tree)
}

// runMaintenance drives the running run, and starts one when the schedule
// says, until ctx is done. A replica leaves both to the primary.
func (s *Server) runMaintenance(ctx context.Context) {
	ops := serverMaint{s}
	last := time.Now()
	wake := s.maint.wakeup()
	for {
		if !s.isReplica() {
			s.maintSchedule(ctx, &last)
			run, err := s.rec.MaintenanceRun()
			if err == nil && run != nil && run.State == maintRunning {
				more := maintStep(ctx, ops, run)
				if err := ops.save(run); err != nil {
					slog.Error("maintenance: saving the run", "err", err)
				}
				if run.State == maintFailed {
					s.raise("maintenance.failed", "", "The maintenance run failed: "+run.Error, nil)
				}
				if more {
					continue
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-time.After(maintPoll):
		}
	}
}

// maintSchedule starts a run when the schedule had a time since last.
func (s *Server) maintSchedule(ctx context.Context, last *time.Time) {
	now := time.Now()
	since := *last
	if now.Sub(since) < 30*time.Second {
		return
	}
	*last = now
	st, err := s.runningSettings(ctx)
	if err != nil || st.MaintenanceSchedule == "" {
		return
	}
	sched, err := cron.Parse(st.MaintenanceSchedule)
	if err != nil || sched.Next(since).After(now) {
		return
	}
	if _, err := s.startMaintenance(ctx, "schedule", orDefault(st.MaintenanceReboot, "if-required"), orDefault(st.MaintenanceReleases, "patch")); err != nil {
		slog.Warn("maintenance: the scheduled run did not start", "err", err)
		now := time.Now()
		run := &models.MaintenanceRun{ID: now.Unix(), User: "schedule", Started: now, Log: []models.MaintenanceEvent{}}
		fail(run, now, "the scheduled run did not start: %v", err)
		if old, _ := s.rec.MaintenanceRun(); old == nil || old.State != maintRunning {
			_ = s.rec.SetMaintenanceRun(run)
		}
	}
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// ----- the actions -----

func startUpgrade(s *Server, c *echo.Context, a *actionCtx) error {
	var in struct {
		Reboot   string `json:"reboot"`
		Releases string `json:"releases"`
	}
	if len(a.body) > 0 {
		if err := json.Unmarshal(a.body, &in); err != nil {
			return errJSON(c, http.StatusBadRequest, "the body: "+err.Error())
		}
	}
	ctx := c.Request().Context()
	st, err := s.runningSettings(ctx)
	if err != nil {
		return err
	}
	reboot := orDefault(in.Reboot, orDefault(st.MaintenanceReboot, "if-required"))
	releases := orDefault(in.Releases, orDefault(st.MaintenanceReleases, "patch"))
	run, err := s.startMaintenance(ctx, currentUser(c).Username, reboot, releases)
	var em errMaint
	if errors.As(err, &em) {
		return errJSON(c, http.StatusConflict, em.msg)
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"id": run.ID})
}

func upgradeStatus(s *Server, c *echo.Context, a *actionCtx) error {
	if !currentAccess(c).readsAll() {
		return errJSON(c, http.StatusForbidden, "only a global admin or viewer may see the maintenance runs")
	}
	out := map[string]any{"hosts": []any{}, "log": []any{}}
	if st, err := s.runningSettings(c.Request().Context()); err == nil && st.MaintenanceSchedule != "" {
		if sched, err := cron.Parse(st.MaintenanceSchedule); err == nil {
			out["next"] = sched.Next(time.Now()).Format(time.RFC3339)
		}
	}
	run, err := s.rec.MaintenanceRun()
	if err != nil {
		return err
	}
	if run != nil {
		out["id"], out["state"], out["user"] = run.ID, run.State, run.User
		out["started"] = run.Started.Format(time.RFC3339)
		if run.Finished != nil {
			out["finished"] = run.Finished.Format(time.RFC3339)
		}
		out["reboot"], out["releases"], out["error"] = run.Reboot, run.Releases, run.Error
		hosts := []map[string]any{}
		for _, h := range run.Hosts {
			hosts = append(hosts, map[string]any{"name": h.Name, "phase": h.Phase, "release": h.Release})
		}
		out["hosts"] = hosts
		log := []map[string]any{}
		for _, e := range run.Log {
			log = append(log, map[string]any{"time": e.Time.Format(time.RFC3339), "message": e.Message})
		}
		out["log"] = log
	}
	return c.JSON(http.StatusOK, out)
}
