// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/models"
)

// fakeHost is a host the fake maintenance ops run jobs on: each job
// finishes at the next look (system) after it started.
type fakeHost struct {
	name     string
	packages int
	release  string // installed agent release
	boot     time.Time
	needBoot bool
	jobs     map[string]string // job -> state
	down     int               // looks that fail (rebooting)
	failJob  string
}

type fakeMaint struct {
	t      time.Time
	hosts  map[uint]*fakeHost
	active uint
	ready  bool
	calls  []string
	saved  int
	tags   []string
}

func (f *fakeMaint) now() time.Time { f.t = f.t.Add(time.Second); return f.t }

func (f *fakeMaint) system(_ context.Context, id uint) (*agentapi.SystemStatus, error) {
	h := f.hosts[id]
	if h.down > 0 {
		h.down--
		if h.down == 0 {
			h.boot = h.boot.Add(time.Hour)
			h.needBoot = false
			h.jobs = map[string]string{} // the agent forgets the check
		}
		return nil, errors.New("connection refused")
	}
	st := &agentapi.SystemStatus{RebootRequired: h.needBoot, Packages: make([]agentapi.PackageUpgrade, h.packages)}
	b := h.boot
	st.BootTime = &b
	rel := &agentapi.Releases{Installed: map[string]string{"agent": h.release}}
	for _, t := range f.tags {
		rel.Releases = append(rel.Releases, agentapi.Release{Tag: t, Installable: true})
	}
	for name, state := range h.jobs {
		if state == agentapi.JobRunning {
			state = agentapi.JobSucceeded
			if name == h.failJob {
				state = agentapi.JobFailed
			}
			h.jobs[name] = state
			if state == agentapi.JobSucceeded {
				switch name {
				case agentapi.JobUpgrade:
					h.packages, h.needBoot = 0, true
				case agentapi.JobCheck:
					st.Releases = rel
				}
			}
		}
		if name == agentapi.JobCheck {
			st.Releases = rel
		}
		st.Jobs = append(st.Jobs, agentapi.SystemJob{Name: name, State: state, Output: "out"})
	}
	return st, nil
}

func (f *fakeMaint) startJob(_ context.Context, id uint, req agentapi.SystemJobRequest) error {
	h := f.hosts[id]
	if h.down > 0 {
		return errors.New("connection refused")
	}
	f.calls = append(f.calls, fmt.Sprintf("%s %s%s", h.name, req.Job, req.Release))
	if h.jobs == nil {
		h.jobs = map[string]string{}
	}
	h.jobs[req.Job] = agentapi.JobRunning
	if req.Job == agentapi.JobUpdate {
		h.release = req.Release
	}
	return nil
}

func (f *fakeMaint) reboot(_ context.Context, id uint) error {
	h := f.hosts[id]
	f.calls = append(f.calls, h.name+" reboot")
	h.down = 3
	if f.active == id {
		f.active = 3 - id // a clean shutdown hands over
	}
	return nil
}

func (f *fakeMaint) pair(context.Context) (maintPair, error) {
	ready := f.ready
	for _, h := range f.hosts {
		if h.down > 0 {
			ready = false
		}
	}
	return maintPair{Active: f.hosts[f.active].name, Ready: ready}, nil
}

func (f *fakeMaint) switchOver(_ context.Context, from, to uint) error {
	if f.active != from {
		return errors.New("not active")
	}
	f.calls = append(f.calls, fmt.Sprintf("switch %s→%s", f.hosts[from].name, f.hosts[to].name))
	f.active = to
	return nil
}

func (f *fakeMaint) save(*models.MaintenanceRun) error { f.saved++; return nil }

// drive steps the run until it ends, as runMaintenance does.
func drive(t *testing.T, f *fakeMaint, run *models.MaintenanceRun) {
	t.Helper()
	for i := 0; run.State == maintRunning; i++ {
		if i > 1000 {
			t.Fatalf("the run does not end: %+v", run)
		}
		maintStep(context.Background(), f, run)
		f.t = f.t.Add(maintPoll)
	}
}

func newRun(reboot, releases, active string, hosts ...*fakeHost) *models.MaintenanceRun {
	run := &models.MaintenanceRun{State: maintRunning, Reboot: reboot, Releases: releases, Active: active}
	for i, h := range hosts {
		run.Hosts = append(run.Hosts, models.MaintenanceHost{FirewallID: uint(i + 1), Name: h.name, Phase: phasePending})
	}
	return run
}

func TestMaintenanceStandalone(t *testing.T) {
	h := &fakeHost{name: "fw", packages: 3, release: "1.4.0"}
	f := &fakeMaint{hosts: map[uint]*fakeHost{1: h}, tags: []string{"v1.5.0", "v1.4.2", "v1.4.1"}}
	run := newRun("if-required", "patch", "", h)
	drive(t, f, run)
	if run.State != maintSucceeded {
		t.Fatalf("state %s: %s", run.State, run.Error)
	}
	want := []string{"fw check", "fw upgrade", "fw updatev1.4.2", "fw reboot"}
	if !slices.Equal(f.calls, want) {
		t.Errorf("calls %q, want %q", f.calls, want)
	}
	if f.saved == 0 {
		t.Error("the run was not saved before the reboot")
	}
}

func TestMaintenanceNothingToDo(t *testing.T) {
	h := &fakeHost{name: "fw", release: "1.4.2"}
	f := &fakeMaint{hosts: map[uint]*fakeHost{1: h}, tags: []string{"v1.5.0", "v1.4.2"}}
	run := newRun("if-required", "patch", "", h)
	drive(t, f, run)
	if run.State != maintSucceeded || !slices.Equal(f.calls, []string{"fw check"}) {
		t.Errorf("state %s, calls %q", run.State, f.calls)
	}
}

func TestMaintenanceCluster(t *testing.T) {
	// fw1 (id 1) is the standby, fw2 active: fw1 goes first.
	a := &fakeHost{name: "fw1", packages: 1, release: "1.4.0"}
	b := &fakeHost{name: "fw2", packages: 1, release: "1.4.0"}
	f := &fakeMaint{hosts: map[uint]*fakeHost{1: a, 2: b}, active: 2, ready: true}
	run := newRun("if-required", "none", "fw2", a, b)
	drive(t, f, run)
	if run.State != maintSucceeded {
		t.Fatalf("state %s: %s\n%v", run.State, run.Error, run.Log)
	}
	want := []string{
		"fw1 check", "fw1 upgrade", "fw1 reboot",
		"fw2 check", "switch fw2→fw1", "fw2 upgrade", "fw2 reboot",
		"switch fw1→fw2",
	}
	if !slices.Equal(f.calls, want) {
		t.Errorf("calls %q\nwant  %q", f.calls, want)
	}
	if f.active != 2 {
		t.Errorf("active %d, want fw2 again", f.active)
	}
}

func TestMaintenanceStopsBeforeTheSecondHost(t *testing.T) {
	a := &fakeHost{name: "fw1", packages: 1, failJob: agentapi.JobUpgrade}
	b := &fakeHost{name: "fw2", packages: 1}
	f := &fakeMaint{hosts: map[uint]*fakeHost{1: a, 2: b}, active: 2, ready: true}
	run := newRun("always", "none", "fw2", a, b)
	drive(t, f, run)
	if run.State != maintFailed || !strings.Contains(run.Error, "fw1") {
		t.Fatalf("state %s, error %q", run.State, run.Error)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "fw2") || strings.HasPrefix(c, "switch") {
			t.Errorf("touched fw2: %q", f.calls)
		}
	}
}

func TestMaintenanceWaitsForFailover(t *testing.T) {
	a := &fakeHost{name: "fw1"}
	b := &fakeHost{name: "fw2"}
	f := &fakeMaint{hosts: map[uint]*fakeHost{1: a, 2: b}, active: 2, ready: false}
	run := newRun("never", "none", "fw2", a, b)
	run.Host = 1
	run.Hosts[0].Phase = phaseDone
	drive(t, f, run)
	if run.State != maintFailed || !strings.Contains(run.Error, "handover") {
		t.Fatalf("state %s, error %q", run.State, run.Error)
	}
	if slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "switch") || strings.Contains(c, "upgrade") }) {
		t.Errorf("went on without a ready cluster: %q", f.calls)
	}
}

func TestPatchRelease(t *testing.T) {
	r := &agentapi.Releases{Installed: map[string]string{"agent": "1.4.0"}, Releases: []agentapi.Release{
		{Tag: "v1.5.0", Installable: true},
		{Tag: "v1.4.3", Installable: true, Broken: "bad"},
		{Tag: "v1.4.2-rc1", Installable: true},
		{Tag: "v1.4.2", Installable: true, Prerelease: true},
		{Tag: "v1.4.1", Installable: true},
		{Tag: "v1.3.9", Installable: true},
	}}
	if got := patchRelease(r); got != "v1.4.1" {
		t.Errorf("patchRelease = %q, want v1.4.1", got)
	}
	r.Installed["agent"] = "1.4.1"
	if got := patchRelease(r); got != "" {
		t.Errorf("patchRelease = %q, want none", got)
	}
}

func TestRebooted(t *testing.T) {
	boot := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { b := boot.Add(d); return &b }
	for _, c := range []struct {
		before, now *time.Time
		want        bool
	}{
		{at(0), at(0), false},
		{at(0), at(time.Second), false}, // btime moved with the clock
		{at(0), at(-time.Second), false},
		{at(0), at(time.Hour), true},
		{nil, at(0), true},
		{at(0), nil, false},
	} {
		if got := rebooted(c.before, c.now); got != c.want {
			t.Errorf("rebooted(%v, %v) = %v", c.before, c.now, got)
		}
	}
}
