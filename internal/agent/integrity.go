// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

// The integrity checks (dev/design-integrity.md; the package checks are
// integrity_pkg.go): every file the
// agent renders is compared with what its last apply (or a resolv.conf or
// named.conf update after a DHCP change) wrote, by checksum and mode, so
// a difference is a change made by something else, never a new release
// rendering differently. A finding is reported once when it appears or
// changes and once when it is resolved, in the journal under its own
// identifier (IntegritySyslogIdentifier, forwarded by rsyslog like the
// rest) and in GET /v1/integrity. Nothing is ever written back on its own:
// that is the reapply action's (POST /v1/integrity/reapply).

// IntegritySyslogIdentifier is the journal's SYSLOG_IDENTIFIER of the
// integrity alerts.
const IntegritySyslogIdentifier = "portitor-integrity"

// integrityEvents is how many events GET /v1/integrity keeps.
const integrityEvents = 100

// expectedFile is what a rendered file should be.
type expectedFile struct {
	SHA256 string      `json:"sha256"`
	Mode   fs.FileMode `json:"mode"`
	// Secret files get no diff.
	Secret bool `json:"secret,omitempty"`
	// content is what was written, for the diff; not kept on disk (a
	// restart applies again, which writes it).
	content string
}

// diskFile is a file as found on disk; nil when it doesn't exist.
type diskFile struct {
	SHA256  string
	Mode    fs.FileMode
	Content []byte
}

// planIntegrity compares the expected files with what is on disk (a
// missing file nil in found): the findings by path. Pure.
func planIntegrity(expected map[string]expectedFile, found map[string]*diskFile) map[string]agentapi.IntegrityFinding {
	out := map[string]agentapi.IntegrityFinding{}
	for path, want := range expected {
		got := found[path]
		f := agentapi.IntegrityFinding{Path: path, Class: "rendered"}
		switch {
		case got == nil:
			f.Kind = "missing"
		case got.SHA256 != want.SHA256:
			f.Kind = "modified"
			if want.Secret || want.content == "" {
				f.Detail = fmt.Sprintf("expected sha256 %s, found %s", want.SHA256, got.SHA256)
			} else {
				f.Detail = unifiedDiff(path, want.content, string(got.Content))
			}
		case got.Mode.Perm() != want.Mode.Perm():
			f.Kind = "mode"
			f.Detail = fmt.Sprintf("expected mode %#o, found %#o", want.Mode.Perm(), got.Mode.Perm())
		default:
			continue
		}
		out[path] = f
	}
	return out
}

// findingKey is what makes a finding "changed": its kind and what was found.
func findingKey(f agentapi.IntegrityFinding) string { return f.Kind + "\x00" + f.Detail }

// integrity keeps the expected files, the findings and the events.
type integrity struct {
	mu       sync.Mutex
	file     string // integrity-rendered.json
	dry      bool
	expected map[string]expectedFile
	findings map[string]agentapi.IntegrityFinding
	events   []agentapi.IntegrityEvent
	last     time.Time
	interval time.Duration
	// alert sends an event to the journal (journalAlert; a fake in tests).
	alert func(ev agentapi.IntegrityEvent, detail string)
	now   func() time.Time

	// The package checks (integrity_pkg.go). pkgMu keeps two from running
	// at once; the rest is under mu.
	pkgMu       sync.Mutex
	baseFile    string // integrity-baseline.json
	base        baseline
	pkgInterval time.Duration
	lastPkg     time.Time
	pkgErr      string
	// What the last package check found: the packaged files' checksums,
	// the packages, Portitor's files; what an acknowledgement takes.
	sums, pkgs, portitor, unowned              map[string]string
	portitorGlobs, unownedPlaces, unownedGlobs []string
	run                                        func(ctx context.Context, name string, args ...string) ([]byte, error)
	// The watch (integrity_watch.go): the packaged files by path (their
	// package) and their directories, what changed since the last look,
	// the loop's wake-up, and whether it runs.
	packaged     map[string]string
	packagedDirs map[string]bool
	// dirInterest caches interestingDir; nil when the files changed.
	dirInterest map[string]bool
	trig        watchTriggers
	wake        chan struct{}
	watching    bool
	watchErr    string
	// updateJob says whether the agent's Debian upgrade runs and when it
	// last ended (nil in tests).
	updateJob func(ctx context.Context) (running bool, ended time.Time)
}

// newIntegrity reads the rendered files' checksums from file and the
// package checks' baseline from baseFile.
func newIntegrity(file, baseFile string, dry bool) *integrity {
	in := &integrity{file: file, dry: dry, expected: map[string]expectedFile{},
		findings: map[string]agentapi.IntegrityFinding{}, alert: journalAlert, now: time.Now,
		interval:    fwconfig.DefaultIntegrityRenderedMinutes * time.Minute,
		baseFile:    baseFile,
		pkgInterval: fwconfig.DefaultIntegrityPackageHours * time.Hour,
		run:         runQuiet, portitorGlobs: portitorGlobs, unownedPlaces: unownedPlaces, unownedGlobs: unownedGlobs, wake: make(chan struct{}, 1)}
	_ = readJSON(baseFile, &in.base)
	if in.base.Packages == nil {
		in.base.Packages = map[string]string{}
	}
	if in.base.Portitor == nil {
		in.base.Portitor = map[string]string{}
	}
	if in.base.Unowned == nil {
		in.base.Unowned = map[string]string{}
	}
	if in.base.Acks == nil {
		in.base.Acks = map[string]agentapi.IntegrityAck{}
	}
	for p, f := range in.base.Findings {
		in.findings[p] = f
	}
	var saved struct {
		Files map[string]expectedFile `json:"files"`
	}
	if err := readJSON(file, &saved); err == nil && saved.Files != nil {
		in.expected = saved.Files
	}
	return in
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// wrote records a file the agent wrote (or found as it should be). old is
// what was there before (nil: nothing); when that was neither what the
// agent last wrote nor the new content, something else had changed it and
// the write has put it back: an event of its own, and a finding of it
// resolved.
func (in *integrity) wrote(f render.File, old []byte) {
	if in.dry {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	newSum := sum([]byte(f.Content))
	if prev, ok := in.expected[f.Path]; ok && old != nil {
		if s := sum(old); s != prev.SHA256 && s != newSum {
			in.event(agentapi.IntegrityEvent{Path: f.Path, Event: "overwritten", Kind: "modified"}, "")
		}
	}
	if _, ok := in.findings[f.Path]; ok {
		delete(in.findings, f.Path)
		in.event(agentapi.IntegrityEvent{Path: f.Path, Event: "resolved"}, "")
	}
	if _, ok := in.expected[f.Path]; !ok {
		in.dirInterest = nil
	}
	in.expected[f.Path] = expectedFile{SHA256: newSum, Mode: f.Mode, Secret: f.Secret, content: f.Content}
}

// keepOnly forgets the files no longer rendered, and their findings, and
// saves the expected files.
func (in *integrity) keepOnly(keep map[string]bool) {
	if in.dry {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	for p := range in.expected {
		if !keep[p] {
			in.dirInterest = nil
			delete(in.expected, p)
			delete(in.findings, p)
		}
	}
	in.saveLocked()
}

func (in *integrity) save() {
	if in.dry {
		return
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.saveLocked()
}

func (in *integrity) saveLocked() {
	if err := writeJSON(in.file, struct {
		Files map[string]expectedFile `json:"files"`
	}{in.expected}, 0o600); err != nil {
		slog.Error("integrity: save the expected files", "err", err)
	}
}

// setInterval takes the document's intervals (0: off).
func (in *integrity) setInterval(rendered, pkg time.Duration) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.interval, in.pkgInterval = rendered, pkg
	if rendered == 0 {
		in.findings = map[string]agentapi.IntegrityFinding{}
	}
}

// rendered says whether the rendered files are known.
func (in *integrity) rendered() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return len(in.expected) > 0
}

func (in *integrity) due() bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return !in.dry && in.interval > 0 && in.now().Sub(in.last) >= in.interval
}

// check reads the expected files and reports what changed since the last
// check. The caller holds the agent's lock, so no apply writes meanwhile.
func (in *integrity) check() {
	in.mu.Lock()
	defer in.mu.Unlock()
	found := map[string]*diskFile{}
	for path, want := range in.expected {
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		d := &diskFile{SHA256: sum(data), Mode: st.Mode()}
		if !want.Secret {
			d.Content = data
		}
		found[path] = d
	}
	in.last = in.now()
	in.merge(map[string]bool{classRendered: true}, planIntegrity(in.expected, found))
}

// merge takes a check's findings of the classes it checked: new or
// changed ones and resolved ones are events, unchanged ones stay as they
// are.
func (in *integrity) merge(classes map[string]bool, now map[string]agentapi.IntegrityFinding) {
	in.mergeIn(func(f agentapi.IntegrityFinding) bool { return classes[f.Class] }, now)
}

// mergeIn is merge for the findings a check covered, as scope says.
func (in *integrity) mergeIn(scope func(agentapi.IntegrityFinding) bool, now map[string]agentapi.IntegrityFinding) {
	paths := make([]string, 0, len(now)+len(in.findings))
	for p := range now {
		paths = append(paths, p)
	}
	for p, f := range in.findings {
		if _, ok := now[p]; !ok && scope(f) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		f, isNow := now[p]
		old, was := in.findings[p]
		switch {
		case isNow && !was:
			f.FirstSeen = in.now()
			in.findings[p] = f
			in.event(agentapi.IntegrityEvent{Path: p, Event: "found", Kind: f.Kind}, f.Detail)
		case isNow && findingKey(f) != findingKey(old):
			f.FirstSeen = old.FirstSeen
			in.findings[p] = f
			in.event(agentapi.IntegrityEvent{Path: p, Event: "changed", Kind: f.Kind}, f.Detail)
		case !isNow:
			delete(in.findings, p)
			in.event(agentapi.IntegrityEvent{Path: p, Event: "resolved"}, "")
		}
	}
}

func (in *integrity) event(ev agentapi.IntegrityEvent, detail string) {
	ev.Time = in.now()
	in.events = append([]agentapi.IntegrityEvent{ev}, in.events...)
	if len(in.events) > integrityEvents {
		in.events = in.events[:integrityEvents]
	}
	if in.alert != nil {
		in.alert(ev, detail)
	}
}

func (in *integrity) status() agentapi.IntegrityResponse {
	in.mu.Lock()
	defer in.mu.Unlock()
	r := agentapi.IntegrityResponse{Watching: in.watching && in.watchErr == "", WatchError: in.watchErr,
		Enabled: !in.dry && in.interval > 0, IntervalSeconds: int64(in.interval / time.Second),
		Files: len(in.expected), Findings: []agentapi.IntegrityFinding{}, Events: append([]agentapi.IntegrityEvent{}, in.events...),
		PackageIntervalSeconds: int64(in.pkgInterval / time.Second), PackageError: in.pkgErr,
		Updating: in.now().Before(in.base.HoldUntil), Acknowledged: []agentapi.IntegrityAck{}}
	if !in.last.IsZero() {
		t := in.last
		r.LastCheck = &t
	}
	if !in.lastPkg.IsZero() {
		t := in.lastPkg
		r.LastPackageCheck = &t
	}
	for _, a := range in.base.Acks {
		r.Acknowledged = append(r.Acknowledged, a)
	}
	sort.Slice(r.Acknowledged, func(i, j int) bool { return r.Acknowledged[i].Path < r.Acknowledged[j].Path })
	for _, f := range in.findings {
		r.Findings = append(r.Findings, f)
	}
	sort.Slice(r.Findings, func(i, j int) bool { return r.Findings[i].Path < r.Findings[j].Path })
	return r
}

// integrityLoop checks the rendered files at the document's interval and
// the packages at theirs, and what the watch says changed (about
// watchDebounce after the change). A rendered check waits for no apply:
// one running leaves it for the next turn.
func (a *Agent) integrityLoop(ctx context.Context) {
	a.integ.startWatch(ctx)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.integ.wake:
			select {
			case <-ctx.Done():
				return
			case <-time.After(watchDebounce):
			}
		}
		trig := a.integ.takeTriggers()
		if a.integ.due() || trig.rendered {
			if a.mu.TryLock() {
				if a.applied != nil && a.pending == nil {
					a.integ.check()
				}
				a.mu.Unlock()
			} else {
				a.integ.retrigger()
			}
		}
		// The package checks need the rendered files known (to leave
		// them out): after the first apply. While an update runs, its
		// end checks.
		if !a.integ.rendered() || a.integ.held(ctx) {
			continue
		}
		if trig.quick {
			a.integ.refreshPackaged()
			a.integ.quickCheck(ctx, false)
		}
		if len(trig.pkgs) > 0 {
			a.integ.verifyPackages(ctx, trig.pkgs)
		}
		if a.integ.packageDue() {
			a.integ.packageCheck(ctx, false, "")
			a.integ.refreshPackaged()
		}
	}
}

// Integrity is GET /v1/integrity.
func (a *Agent) Integrity() agentapi.IntegrityResponse { return a.integ.status() }

// ReapplyIntegrity applies the running document again, which writes every
// rendered file back as it should be (POST /v1/integrity/reapply).
func (a *Agent) ReapplyIntegrity(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.applied == nil {
		return errors.New("no configuration applied yet")
	}
	if a.pending != nil {
		return errors.New("a change is waiting for confirmation")
	}
	a.log.Infof("applying generation %d again to write the files back", a.applied.Generation)
	err := a.applyLocked(ctx, *a.applied)
	if err != nil {
		a.lastError = err.Error()
	}
	a.log.Take()
	return err
}

// journalAlert sends an integrity event to the journal under
// IntegritySyslogIdentifier, as one line of JSON (warning; resolved
// notice). Without a journal it goes to the agent's log.
func journalAlert(ev agentapi.IntegrityEvent, detail string) {
	msg := struct {
		agentapi.IntegrityEvent
		Detail string `json:"detail,omitempty"`
	}{ev, detail}
	if len(msg.Detail) > 4000 {
		msg.Detail = msg.Detail[:4000] + "\n..."
	}
	line, _ := json.Marshal(msg)
	prio := "4"
	if ev.Event == "resolved" {
		prio = "5"
	}
	if err := journalSend(map[string]string{"SYSLOG_IDENTIFIER": IntegritySyslogIdentifier, "PRIORITY": prio,
		"MESSAGE": "integrity: " + ev.Event + " " + ev.Path + " " + string(line)}); err != nil {
		slog.Warn("integrity", "event", ev.Event, "path", ev.Path, "kind", ev.Kind)
	}
}

// journalSend writes one entry to the journal by its native protocol.
// Values must be one line (JSON escapes its newlines).
func journalSend(fields map[string]string) error {
	conn, err := net.Dial("unixgram", "/run/systemd/journal/socket")
	if err != nil {
		return err
	}
	defer conn.Close()
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + strings.ReplaceAll(fields[k], "\n", " ") + "\n")
	}
	_, err = conn.Write([]byte(b.String()))
	return err
}

// unifiedDiff is a unified diff of two texts with three lines of context;
// one too large to compute says so.
func unifiedDiff(path, a, b string) string {
	x, y := splitLines(a), splitLines(b)
	if len(x)*len(y) > 4_000_000 {
		return fmt.Sprintf("the file differs (%d lines expected, %d found; too large to show)", len(x), len(y))
	}
	// Longest common subsequence, then the edit script.
	n, m := len(x), len(y)
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	type op struct {
		c    byte // ' ', '-', '+'
		text string
		i, j int // line numbers (0-based) in a and b before the op
	}
	var ops []op
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			ops = append(ops, op{' ', x[i], i, j})
			i, j = i+1, j+1
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			ops = append(ops, op{'-', x[i], i, j})
			i++
		default:
			ops = append(ops, op{'+', y[j], i, j})
			j++
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s (expected)\n+++ %s (found)\n", path, filepath.Base(path))
	const ctx = 3
	for k := 0; k < len(ops); {
		if ops[k].c == ' ' {
			k++
			continue
		}
		start := max(0, k-ctx)
		end := k
		for end < len(ops) {
			if ops[end].c != ' ' {
				end++
				continue
			}
			run := end
			for run < len(ops) && ops[run].c == ' ' {
				run++
			}
			if run-end > 2*ctx || run == len(ops) {
				end = min(len(ops), end+ctx)
				break
			}
			end = run
		}
		var na, nb int
		for _, o := range ops[start:end] {
			if o.c != '+' {
				na++
			}
			if o.c != '-' {
				nb++
			}
		}
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", ops[start].i+1, na, ops[start].j+1, nb)
		for _, o := range ops[start:end] {
			out.WriteByte(o.c)
			out.WriteString(o.text)
			out.WriteByte('\n')
		}
		k = end
	}
	return out.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}
