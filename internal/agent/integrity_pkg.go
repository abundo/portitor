// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
)

// The package checks (dev/design-integrity.md, phase 2), every
// PackageInterval, at low CPU and IO priority:
//
//   - packaged: the files of Debian's packages against their md5sums
//     (dpkg --verify), the rendered files left out (the rendered check has
//     them);
//   - portitor: Portitor's binaries, its installer copy and its units
//     against their checksums as the last update (or the first check) left
//     them;
//   - packages: the installed packages and versions against the same
//     baseline, a change made by anything but an update one finding.
//
// An update (install.py's update-begin and update-end, or the agent's own
// Debian upgrade job) holds the checks, and its end takes what it changed
// as the new baseline: an update is no alert. A packaged change can be
// acknowledged (kept with its checksum, quiet until the file changes
// again); acknowledging a portitor or packages finding takes what is
// there now as the baseline.

// Finding classes.
const (
	classRendered = "rendered"
	classPackaged = "packaged"
	classPortitor = "portitor"
	classPackages = "packages"
)

// packagesPath is the packages finding's path.
const packagesPath = "packages"

// updateHold is how long an update-begin holds the checks without an end.
const updateHold = 2 * time.Hour

// portitorGlobs are Portitor's own files: what install.py installs.
var portitorGlobs = []string{
	"/usr/bin/portitor*",
	"/usr/lib/portitor/*",
	"/etc/systemd/system/portitor*",
}

// baseline is integrity-baseline.json.
type baseline struct {
	// Taken is when the packages and Portitor's files were last taken as
	// they are (zero: never, so the next check takes them).
	Taken    time.Time         `json:"taken"`
	Packages map[string]string `json:"packages"`
	Portitor map[string]string `json:"portitor"`
	// Acks are the packaged files' changes accepted, by path.
	Acks map[string]agentapi.IntegrityAck `json:"acks"`
	// HoldUntil is set by update-begin.
	HoldUntil time.Time `json:"hold_until,omitempty"`
	// KeepPackages and KeepPortitor are what differed from the baseline
	// at an update's begin (the old value; "" absent): the update's end
	// keeps them as they were, so those changes stay findings.
	KeepPackages map[string]string `json:"keep_packages,omitempty"`
	KeepPortitor map[string]string `json:"keep_portitor,omitempty"`
	// Unowned are the files in unownedPlaces as accepted, KeepUnowned
	// like KeepPortitor.
	Unowned     map[string]string `json:"unowned"`
	KeepUnowned map[string]string `json:"keep_unowned,omitempty"`
	// Findings are the package checks' findings, kept so that a restart
	// (an update, a reboot) reports none of them again.
	Findings map[string]agentapi.IntegrityFinding `json:"findings,omitempty"`
}

// dpkgEntry is a line of dpkg --verify.
type dpkgEntry struct {
	Path     string
	Missing  bool
	Conffile bool
}

// parseDpkgVerify reads dpkg --verify's output: "missing  " or nine
// check flags ('5': the md5sum differs), a space, 'c' for a conffile or a
// space, a space and the path. Only missing files and md5 mismatches are
// taken.
func parseDpkgVerify(out []byte) []dpkgEntry {
	var es []dpkgEntry
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if len(line) < 13 || line[9] != ' ' || line[11] != ' ' {
			continue
		}
		e := dpkgEntry{Path: line[12:], Conffile: line[10] == 'c'}
		flags := line[:9]
		switch {
		case strings.TrimSpace(flags) == "missing":
			e.Missing = true
		case flags[2] == '5':
		default:
			continue
		}
		es = append(es, e)
	}
	return es
}

// parseDpkgQuery reads dpkg-query -W -f '${binary:Package}\t${Version}\t${db:Status-Status}\n':
// the installed packages' versions.
func parseDpkgQuery(out []byte) map[string]string {
	pkgs := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) == 3 && f[2] == "installed" && f[0] != "" {
			pkgs[f[0]] = f[1]
		}
	}
	return pkgs
}

// planPackaged turns dpkg --verify's entries into findings, the rendered
// files left out; sums are the files' checksums now (by path; absent:
// missing). Pure.
func planPackaged(es []dpkgEntry, sums map[string]string, rendered map[string]bool) map[string]agentapi.IntegrityFinding {
	out := map[string]agentapi.IntegrityFinding{}
	for _, e := range es {
		if rendered[e.Path] {
			continue
		}
		f := agentapi.IntegrityFinding{Path: e.Path, Class: classPackaged, Kind: "modified"}
		what := "file"
		if e.Conffile {
			what = "configuration file"
		}
		s, ok := sums[e.Path]
		if e.Missing || !ok {
			f.Kind = "missing"
			f.Detail = "the package's " + what + " is missing"
		} else {
			f.Detail = fmt.Sprintf("the package's %s differs from its checksum; sha256 now %s", what, s)
		}
		out[e.Path] = f
	}
	return out
}

// planPortitor compares Portitor's files with the baseline. Pure.
func planPortitor(base, now map[string]string) map[string]agentapi.IntegrityFinding {
	out := map[string]agentapi.IntegrityFinding{}
	for p, want := range base {
		f := agentapi.IntegrityFinding{Path: p, Class: classPortitor}
		got, ok := now[p]
		switch {
		case !ok:
			f.Kind, f.Detail = "missing", "expected sha256 "+want
		case got != want:
			f.Kind, f.Detail = "modified", fmt.Sprintf("expected sha256 %s, found %s", want, got)
		default:
			continue
		}
		out[p] = f
	}
	for p, got := range now {
		if _, ok := base[p]; !ok {
			out[p] = agentapi.IntegrityFinding{Path: p, Class: classPortitor, Kind: "modified",
				Detail: "a file no update installed; sha256 " + got}
		}
	}
	return out
}

// planPackages compares the installed packages with the baseline: one
// finding listing the changes, or none. Pure.
func planPackages(base, now map[string]string) (agentapi.IntegrityFinding, bool) {
	var lines []string
	for p, v := range now {
		switch old, ok := base[p]; {
		case !ok:
			lines = append(lines, fmt.Sprintf("installed %s %s", p, v))
		case old != v:
			lines = append(lines, fmt.Sprintf("changed %s %s -> %s", p, old, v))
		}
	}
	for p, v := range base {
		if _, ok := now[p]; !ok {
			lines = append(lines, fmt.Sprintf("removed %s %s", p, v))
		}
	}
	if len(lines) == 0 {
		return agentapi.IntegrityFinding{}, false
	}
	sort.Slice(lines, func(i, j int) bool { return pkgOf(lines[i]) < pkgOf(lines[j]) })
	return agentapi.IntegrityFinding{Path: packagesPath, Class: classPackages, Kind: "changed",
		Detail: strings.Join(lines, "\n")}, true
}

func pkgOf(line string) string {
	if f := strings.Fields(line); len(f) > 1 {
		return f[1]
	}
	return line
}

// fileSums are the checksums of the files the globs name (a symlink by
// its target).
func fileSums(globs []string) map[string]string {
	out := map[string]string{}
	for _, g := range globs {
		paths, _ := filepath.Glob(g)
		for _, p := range paths {
			st, err := os.Lstat(p)
			switch {
			case err != nil:
			case st.Mode()&os.ModeSymlink != 0:
				if t, err := os.Readlink(p); err == nil {
					out[p] = "symlink " + t
				}
			case st.Mode().IsRegular():
				if data, err := os.ReadFile(p); err == nil {
					out[p] = sum(data)
				}
			}
		}
	}
	return out
}

// runQuiet runs a read-only query at low CPU and IO priority (not through
// the Runner: it changes nothing, and dpkg --verify may take longer than
// the Runner allows).
func runQuiet(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	argv := append([]string{"-c3", "nice", "-n19", name}, args...)
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "ionice", argv...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		err = fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return out, err
}

// packageCheck runs the package checks. rebaseline takes the packages,
// Portitor's files and the packaged files' new changes as they are (an
// update's end; the first check).
func (in *integrity) packageCheck(ctx context.Context, rebaseline bool, why string) {
	in.pkgMu.Lock()
	defer in.pkgMu.Unlock()
	in.mu.Lock()
	if in.dry || in.pkgInterval == 0 {
		in.mu.Unlock()
		return
	}
	held := in.now().Before(in.base.HoldUntil)
	taken := in.base.Taken
	in.mu.Unlock()
	if in.updateJob != nil {
		running, ended := in.updateJob(ctx)
		if running {
			held = true
		} else if ended.After(taken) && !taken.IsZero() {
			rebaseline, why = true, "the Debian upgrade"
		}
	}
	if held && !rebaseline {
		return
	}
	first := taken.IsZero()
	if first {
		rebaseline, why = true, "the first check"
	}

	verify, err := in.run(ctx, "dpkg", "--verify")
	var exit *exec.ExitError
	if err != nil && !(errors.As(err, &exit) && len(verify) > 0) {
		in.pkgFailed(err)
		return
	}
	query, err := in.run(ctx, "dpkg-query", "-W", "-f", "${binary:Package}\t${Version}\t${db:Status-Status}\n")
	if err != nil {
		in.pkgFailed(err)
		return
	}
	es := parseDpkgVerify(verify)
	sums := map[string]string{}
	for _, e := range es {
		if data, err := os.ReadFile(e.Path); err == nil {
			sums[e.Path] = sum(data)
		}
	}
	pkgs := parseDpkgQuery(query)
	portitor := fileSums(in.portitorGlobs)
	unowned := in.scanUnowned()

	in.mu.Lock()
	defer in.mu.Unlock()
	in.lastPkg, in.pkgErr = in.now(), ""
	rendered := map[string]bool{}
	for p := range in.expected {
		rendered[p] = true
	}
	packaged := planPackaged(es, sums, rendered)
	now := map[string]agentapi.IntegrityFinding{}
	if rebaseline {
		in.base.Packages = keepAsWas(pkgs, in.base.KeepPackages)
		in.base.Portitor = keepAsWas(portitor, in.base.KeepPortitor)
		in.base.Unowned = keepAsWas(unowned, in.base.KeepUnowned)
		in.base.KeepPackages, in.base.KeepPortitor, in.base.KeepUnowned = nil, nil, nil
		in.base.Taken, in.base.HoldUntil = in.now(), time.Time{}
		// The packaged files' changes are accepted at the first check
		// alone: an update installs files that match their packages, so a
		// change found after one was made by something else.
		for p := range packaged {
			if _, ok := in.base.Acks[p]; !ok && first {
				in.base.Acks[p] = agentapi.IntegrityAck{Path: p, Class: classPackaged, SHA256: sums[p],
					User: "update", Time: in.now(), Comment: "taken as the baseline at " + why}
			}
		}
		in.event(agentapi.IntegrityEvent{Path: "", Event: "rebaselined"}, "after "+why)
	}
	in.sums = nil
	in.applyPackaged(packaged, sums, func(string) bool { return true })
	for p, f := range planPortitor(in.base.Portitor, portitor) {
		now[p] = f
	}
	if f, ok := planPackages(in.base.Packages, pkgs); ok {
		now[f.Path] = f
	}
	for p, f := range in.takeUnowned(unowned) {
		now[p] = f
	}
	in.pkgs, in.portitor = pkgs, portitor
	in.merge(map[string]bool{classPortitor: true, classPackages: true, classUnowned: true}, now)
	in.saveBaseLocked()
}

// applyPackaged takes the packaged findings of a check that covered the
// paths inScope says: the accepted changes left out, those gone
// forgotten. The caller holds in.mu.
func (in *integrity) applyPackaged(packaged map[string]agentapi.IntegrityFinding, sums map[string]string, inScope func(string) bool) {
	now := map[string]agentapi.IntegrityFinding{}
	for p, f := range packaged {
		if a, ok := in.base.Acks[p]; ok && a.SHA256 == sums[p] {
			continue
		}
		now[p] = f
	}
	// An accepted change that is gone (the package's file back, or
	// changed again) is forgotten: the next change is reported.
	for p, a := range in.base.Acks {
		if !inScope(p) {
			continue
		}
		if _, ok := packaged[p]; !ok || a.SHA256 != sums[p] {
			delete(in.base.Acks, p)
		}
	}
	if in.sums == nil {
		in.sums = map[string]string{}
	}
	for p, s := range sums {
		in.sums[p] = s
	}
	in.mergeIn(func(f agentapi.IntegrityFinding) bool { return f.Class == classPackaged && inScope(f.Path) }, now)
}

// preUpdateCheck compares the packages and Portitor's files with the
// baseline before an update takes them as the new one, so that a change
// made since the last check is reported, not absorbed by the update. The
// quick parts alone (no dpkg --verify): a second or so.
func (in *integrity) preUpdateCheck(ctx context.Context) { in.quickCheck(ctx, true) }

// quickCheck compares the packages and Portitor's files with the
// baseline; forUpdate keeps what differs for the update's end.
func (in *integrity) quickCheck(ctx context.Context, forUpdate bool) {
	in.mu.Lock()
	skip := in.dry || in.pkgInterval == 0 || in.base.Taken.IsZero() || in.now().Before(in.base.HoldUntil)
	in.mu.Unlock()
	if skip {
		return
	}
	query, err := in.run(ctx, "dpkg-query", "-W", "-f", "${binary:Package}\t${Version}\t${db:Status-Status}\n")
	if err != nil {
		in.pkgFailed(err)
		return
	}
	pkgs := parseDpkgQuery(query)
	portitor := fileSums(in.portitorGlobs)
	unowned := in.scanUnowned()
	in.mu.Lock()
	defer in.mu.Unlock()
	now := planPortitor(in.base.Portitor, portitor)
	if forUpdate {
		in.base.KeepUnowned = differing(in.base.Unowned, unowned)
	}
	for p, f := range in.takeUnowned(unowned) {
		now[p] = f
	}
	if f, ok := planPackages(in.base.Packages, pkgs); ok {
		now[f.Path] = f
	}
	in.pkgs, in.portitor = pkgs, portitor
	if forUpdate {
		in.base.KeepPackages = differing(in.base.Packages, pkgs)
		in.base.KeepPortitor = differing(in.base.Portitor, portitor)
	}
	in.merge(map[string]bool{classPortitor: true, classPackages: true, classUnowned: true}, now)
	in.saveBaseLocked()
}

func (in *integrity) pkgFailed(err error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.lastPkg, in.pkgErr = in.now(), err.Error()
}

// differing is what differs between the baseline and now: the
// baseline's value by key, "" where the baseline has none. Pure.
func differing(base, now map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range now {
		if base[k] != v {
			out[k] = base[k]
		}
	}
	for k, v := range base {
		if _, ok := now[k]; !ok {
			out[k] = v
		}
	}
	return out
}

// keepAsWas is now with the kept keys as they were ("" absent). Pure.
func keepAsWas(now, keep map[string]string) map[string]string {
	out := make(map[string]string, len(now))
	for k, v := range now {
		out[k] = v
	}
	for k, v := range keep {
		if v == "" {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

// packageDue says whether the package checks are due.
func (in *integrity) packageDue() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return !in.dry && in.pkgInterval > 0 && in.now().Sub(in.lastPkg) >= in.pkgInterval
}

// acknowledge accepts a finding as intended.
func (in *integrity) acknowledge(req agentapi.IntegrityAcknowledge) error {
	in.mu.Lock()
	defer in.mu.Unlock()
	f, ok := in.findings[req.Path]
	if !ok {
		return errNotFound{"no finding for " + req.Path}
	}
	switch f.Class {
	case classPackaged:
		in.base.Acks[f.Path] = agentapi.IntegrityAck{Path: f.Path, Class: f.Class, SHA256: in.sums[f.Path],
			User: req.User, Time: in.now(), Comment: req.Comment}
	case classPortitor:
		if s, ok := in.portitor[f.Path]; ok {
			in.base.Portitor[f.Path] = s
		} else {
			delete(in.base.Portitor, f.Path)
		}
	case classPackages:
		in.base.Packages = in.pkgs
	case classUnowned:
		if s, ok := in.unowned[f.Path]; ok {
			in.base.Unowned[f.Path] = s
		}
	default:
		return errors.New("a changed rendered file can't be acknowledged: write it back (the firewall's reapply action) or commit")
	}
	delete(in.findings, f.Path)
	detail := "by " + req.User
	if req.Comment != "" {
		detail += ": " + req.Comment
	}
	in.event(agentapi.IntegrityEvent{Path: f.Path, Event: "acknowledged", Kind: f.Kind}, detail)
	in.saveBaseLocked()
	return nil
}

// updateBegin holds the package checks until updateEnd (or updateHold).
func (in *integrity) updateBegin(ctx context.Context) {
	in.preUpdateCheck(ctx)
	in.mu.Lock()
	defer in.mu.Unlock()
	in.base.HoldUntil = in.now().Add(updateHold)
	in.saveBaseLocked()
}

func (in *integrity) saveBaseLocked() {
	if in.dry {
		return
	}
	in.base.Findings = map[string]agentapi.IntegrityFinding{}
	for p, f := range in.findings {
		if f.Class != classRendered {
			in.base.Findings[p] = f
		}
	}
	if err := writeJSON(in.baseFile, in.base, 0o600); err != nil {
		in.pkgErr = "save the baseline: " + err.Error()
	}
}

// IntegrityUpdateBegin is POST /v1/integrity/update-begin (install.py,
// before it replaces anything).
func (a *Agent) IntegrityUpdateBegin(ctx context.Context) { a.integ.updateBegin(ctx) }

// IntegrityUpdateEnd is POST /v1/integrity/update-end: the checks run now
// and take what the update changed as the baseline.
func (a *Agent) IntegrityUpdateEnd(ctx context.Context) {
	go a.integ.packageCheck(context.WithoutCancel(ctx), true, "an update")
}

// IntegrityAcknowledge is POST /v1/integrity/acknowledge.
func (a *Agent) IntegrityAcknowledge(req agentapi.IntegrityAcknowledge) error {
	return a.integ.acknowledge(req)
}

// upgradeJob says whether the agent's Debian upgrade job runs, and when
// it last ended.
func (m *systemManager) upgradeJob(ctx context.Context) (running bool, ended time.Time) {
	job, ok := m.unitJob(ctx, "", upgradeUnit)
	if !ok {
		return false, time.Time{}
	}
	if job.State == agentapi.JobRunning {
		return true, time.Time{}
	}
	if job.Finished != nil {
		ended = *job.Finished
	}
	return false, ended
}
