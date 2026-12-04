// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/buildinfo"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/idsrules"
	"github.com/abundo/portitor/internal/iplist"
	"github.com/abundo/portitor/internal/render"
)

// The IDS (fwconfig.IDS, dev/design-app-id.md phase 1): Suricata per
// instance (render.Units.Suricata, portitor-suricata@.service), the
// firewall's ruleset downloaded here into render.Paths.IDSRulesDir, and
// the alerts, which Suricata sends to the journal, followed into a ring.

const (
	// idsRulesetTimeout bounds one download of the ruleset.
	idsRulesetTimeout = 10 * time.Minute
)

// applyIDS starts, restarts or stops an instance's Suricata. A changed
// suricata.yaml restarts it (a reload reads the rules alone); a new
// ruleset is reloaded (reloadIDS).
func (a *Agent) applyIDS(ctx context.Context, in *fwconfig.Instance, files render.InstanceFiles, changed map[string]bool) error {
	unit := a.cfg.Units.Suricata(in)
	if in.IDS == nil {
		a.disable(ctx, unit)
		if !a.cfg.DryRun {
			_ = os.Remove(files.Suricata)
		}
		return nil
	}
	// The rules' files exist, empty until the first download, before
	// Suricata reads them.
	if err := idsrules.Prepare(a.cfg.Paths.IDSRulesDir()); err != nil {
		return fmt.Errorf("instance %s: ids: %w", in.Name, err)
	}
	active, _ := a.run.Run(ctx, "", "systemctl", "is-active", unit)
	if strings.TrimSpace(string(active)) != "active" {
		return a.do(ctx, command{Name: "systemctl", Args: []string{"enable", "--now", unit}})
	}
	if changed[files.Suricata] {
		return a.do(ctx, command{Name: "systemctl", Args: []string{"restart", unit}})
	}
	return nil
}

// idsWant lists the units of the instances with an IDS, by instance.
func (a *Agent) idsWant(doc *fwconfig.Document) map[string]string {
	want := map[string]string{}
	for i := range doc.Instances {
		if in := &doc.Instances[i]; in.IDS != nil {
			want[in.Name] = a.cfg.Units.Suricata(in)
		}
	}
	return want
}

// reloadIDS has every running Suricata of the applied document read the
// new ruleset (portitor-suricata@.service's ExecReload: SIGUSR2).
func (a *Agent) reloadIDS(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer a.log.Take()
	if a.applied == nil {
		return nil
	}
	var errs []string
	for _, unit := range a.idsWant(a.applied) {
		if err := a.do(ctx, command{Name: "systemctl", Args: []string{"try-reload-or-restart", unit}}); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("reload: %s", strings.Join(errs, "; "))
	}
	return nil
}

// idsRuleset keeps the applied document's IDS ruleset: downloaded on apply
// when it never was or its URL changed, and again when a task of kind
// fwconfig.TaskIDSRuleset runs, with a conditional request. ruleset.json
// under state_dir records the last download.
type idsRuleset struct {
	fetch func(ctx context.Context, url string, prev idsrules.Validator, tmpDir, dir string) (*idsrules.Result, error)

	mu       sync.Mutex
	cfg      *fwconfig.IDSRuleset // nil: no instance has an IDS
	fetching bool
	again    bool // the URL changed during a download
	meta     idsRulesetMeta
	status   agentapi.IDSRulesetStatus
	loaded   bool // meta read from the file
	wg       sync.WaitGroup
	ctx      context.Context // cancelled by Stop
	stop     context.CancelFunc
}

type idsRulesetMeta struct {
	URL       string             `json:"url"`
	Updated   time.Time          `json:"updated"`
	Changed   time.Time          `json:"changed"`
	Rules     int                `json:"rules"`
	Files     int                `json:"files"`
	Validator idsrules.Validator `json:"validator"`
}

func newIDSRuleset() *idsRuleset {
	// Redirects as for an IP list: never from https to http.
	client := &http.Client{Timeout: idsRulesetTimeout, CheckRedirect: iplist.CheckRedirect}
	ctx, stop := context.WithCancel(context.Background())
	return &idsRuleset{
		fetch: func(ctx context.Context, url string, prev idsrules.Validator, tmpDir, dir string) (*idsrules.Result, error) {
			return idsrules.Fetch(ctx, client, url, prev, "portitor-agent/"+buildinfo.Version, tmpDir, dir)
		},
		ctx:  ctx,
		stop: stop,
	}
}

func (m *idsRuleset) Stop() {
	m.stop()
	m.wg.Wait()
}

func (a *Agent) idsRulesetMetaFile() string {
	return filepath.Join(filepath.Dir(a.cfg.Paths.IDSRulesDir()), "ruleset.json")
}

// Status returns the ruleset's download, nil without one.
func (m *idsRuleset) Status() *agentapi.IDSRulesetStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg == nil {
		return nil
	}
	st := m.status
	return &st
}

// reconcileIDSRuleset takes the ruleset of a just applied document and
// downloads it in the background when it never was or its URL changed.
func (a *Agent) reconcileIDSRuleset(doc *fwconfig.Document) {
	m := a.ids
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.loaded {
		m.loaded = true
		if readJSON(a.idsRulesetMetaFile(), &m.meta) == nil {
			m.setMeta()
		}
	}
	if doc.IDSRuleset == nil {
		m.cfg = nil
		return
	}
	r := *doc.IDSRuleset
	m.cfg = &r
	m.status.URL = r.URL
	current := m.meta.URL == r.URL && !m.meta.Updated.IsZero()
	switch {
	case m.fetching:
		m.again = m.again || !current
	case !current:
		m.status.State = "pending"
		m.fetching = true
		m.wg.Go(func() { _ = a.fetchIDSRuleset(m.ctx) })
	case m.status.State == "" || m.status.State == "pending":
		m.status.State = "ok"
	}
}

func (m *idsRuleset) setMeta() {
	if m.meta.Updated.IsZero() {
		return
	}
	u, c := m.meta.Updated, m.meta.Changed
	m.status.Updated, m.status.Changed = &u, &c
	m.status.Rules, m.status.Files = m.meta.Rules, m.meta.Files
}

// RefreshIDSRuleset downloads the ruleset now and waits for it: a task of
// kind fwconfig.TaskIDSRuleset.
func (a *Agent) RefreshIDSRuleset(ctx context.Context) error {
	if err := a.claimIDSRuleset(); err != nil {
		return err
	}
	return a.fetchIDSRuleset(ctx)
}

// StartIDSRuleset downloads the ruleset in the background (the console's
// portitor request ids ruleset update).
func (a *Agent) StartIDSRuleset() error {
	if err := a.claimIDSRuleset(); err != nil {
		return err
	}
	a.ids.wg.Go(func() { _ = a.fetchIDSRuleset(a.ids.ctx) })
	return nil
}

// claimIDSRuleset marks a download as running, unless one is or there is
// no ruleset.
func (a *Agent) claimIDSRuleset() error {
	m := a.ids
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cfg == nil {
		return errNotFound{"no instance of the applied configuration has an IDS"}
	}
	if m.fetching {
		return errBusy{"the IDS ruleset is being downloaded"}
	}
	m.fetching = true
	return nil
}

// fetchIDSRuleset downloads the ruleset (m.fetching is set) and has the
// Suricatas reload it when it changed.
func (a *Agent) fetchIDSRuleset(ctx context.Context) error {
	m := a.ids
	m.mu.Lock()
	cfg := *m.cfg
	var prev idsrules.Validator
	if m.meta.URL == cfg.URL {
		prev = m.meta.Validator
	}
	m.status.State = "fetching"
	m.mu.Unlock()
	log := slog.With("ids_ruleset", cfg.URL)

	dctx, cancel := context.WithTimeout(ctx, idsRulesetTimeout)
	res, err := m.fetch(dctx, cfg.URL, prev, a.cfg.Paths.StateDir, a.cfg.Paths.IDSRulesDir())
	cancel()
	now := time.Now()

	changed := false
	if err == nil {
		m.mu.Lock()
		meta := m.meta
		meta.URL, meta.Updated, meta.Validator = cfg.URL, now, res.Validator
		if !res.NotModified {
			meta.Changed, meta.Rules, meta.Files = now, res.Rules, res.Files
			changed = true
		}
		err = writeJSON(a.idsRulesetMetaFile(), meta, 0o600)
		m.meta = meta
		m.setMeta()
		m.mu.Unlock()
	}
	// reloadIDS takes a.mu, which is taken before m.mu.
	if changed {
		log.Info("IDS ruleset downloaded", "rules", res.Rules, "files", res.Files)
		if rerr := a.reloadIDS(ctx); rerr != nil {
			err = rerr
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.fetching = false
	m.status.LastAttempt = &now
	if err != nil {
		m.status.State, m.status.LastError = "error", err.Error()
		log.Warn("IDS ruleset download failed", "err", err)
	}
	a.downloadAlarm("ids-ruleset.failed", "", "", "The IDS ruleset", err)
	if err == nil {
		m.status.State, m.status.LastError = "ok", ""
	}
	if m.again && m.cfg != nil && m.ctx.Err() == nil {
		m.again, m.fetching = false, true
		m.wg.Go(func() { _ = a.fetchIDSRuleset(m.ctx) })
	}
	return err
}

// idsAlerts keeps the alerts of the instances' Suricatas: each sends them
// to the journal as syslog messages (render.IDSSyslogIdentifier), one EVE
// JSON object each, which journalctl follows.
type idsAlerts struct {
	dryRun  bool
	entries *ring[agentapi.IDSAlert]

	mu        sync.Mutex
	followers map[string]*idsFollower // by instance
	wg        sync.WaitGroup
}

type idsFollower struct {
	unit   string
	cancel context.CancelFunc
}

func newIDSAlerts(dryRun bool) *idsAlerts {
	return &idsAlerts{
		dryRun:    dryRun,
		entries:   newRing(2000, func(e *agentapi.IDSAlert) *int64 { return &e.ID }),
		followers: map[string]*idsFollower{},
	}
}

// After returns the alerts with an id above after.
func (l *idsAlerts) After(after int64) []agentapi.IDSAlert { return l.entries.After(after) }

// Reconcile follows the units of want (by instance) and stops following
// the others.
func (l *idsAlerts) Reconcile(want map[string]string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for name, f := range l.followers {
		if unit, ok := want[name]; !ok || unit != f.unit {
			f.cancel()
			delete(l.followers, name)
		}
	}
	for name, unit := range want {
		if _, ok := l.followers[name]; ok {
			continue
		}
		log := slog.With("instance", name)
		if l.dryRun {
			log.Info("dry-run: not following the IDS alerts")
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		l.followers[name] = &idsFollower{unit: unit, cancel: cancel}
		l.wg.Go(func() { l.run(ctx, name, unit, log) })
	}
}

func (l *idsAlerts) Stop() {
	l.Reconcile(nil)
	l.wg.Wait()
}

func (l *idsAlerts) run(ctx context.Context, instance, unit string, log *slog.Logger) {
	for {
		err := followJournal(ctx, []string{"--unit=" + unit, "SYSLOG_IDENTIFIER=" + render.IDSSyslogIdentifier,
			"SYSLOG_FACILITY=" + strconv.Itoa(render.IDSSyslogFacility)}, func(line []byte) {
			if e, ok := parseJournalAlert(line); ok {
				e.Instance = instance
				l.entries.add(e)
			}
		})
		if ctx.Err() != nil {
			return
		}
		log.Warn("IDS alerts", "err", err)
		if !sleepCtx(ctx, 5*time.Second) {
			return
		}
	}
}

// eveAlert is the part of Suricata's EVE alert record the GUI shows.
type eveAlert struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	FlowID    uint64 `json:"flow_id"`
	SrcIP     string `json:"src_ip"`
	SrcPort   uint16 `json:"src_port"`
	DestIP    string `json:"dest_ip"`
	DestPort  uint16 `json:"dest_port"`
	Proto     string `json:"proto"`
	AppProto  string `json:"app_proto"`
	Alert     struct {
		SignatureID uint64 `json:"signature_id"`
		Rev         int    `json:"rev"`
		Signature   string `json:"signature"`
		Category    string `json:"category"`
		Severity    int    `json:"severity"`
	} `json:"alert"`
}

// eveTime is EVE's timestamp layout.
const eveTime = "2006-01-02T15:04:05.999999-0700"

// parseJournalAlert makes an alert of a journal record (journalctl's
// JSON) whose message is an EVE alert; ok is false for anything else.
func parseJournalAlert(line []byte) (e agentapi.IDSAlert, ok bool) {
	var rec struct {
		Message  any    `json:"MESSAGE"` // a byte array when not UTF-8
		Realtime string `json:"__REALTIME_TIMESTAMP"`
	}
	if json.Unmarshal(line, &rec) != nil {
		return e, false
	}
	msg, _ := rec.Message.(string)
	if i := strings.IndexByte(msg, '{'); i >= 0 {
		msg = msg[i:]
	}
	var ev eveAlert
	if json.Unmarshal([]byte(msg), &ev) != nil || ev.EventType != "alert" {
		return e, false
	}
	src, err1 := netip.ParseAddr(ev.SrcIP)
	dst, err2 := netip.ParseAddr(ev.DestIP)
	if err1 != nil || err2 != nil {
		return e, false
	}
	e = agentapi.IDSAlert{
		Time:        time.Now(),
		Src:         src.Unmap().String(),
		SrcPort:     ev.SrcPort,
		Dst:         dst.Unmap().String(),
		DstPort:     ev.DestPort,
		Proto:       ev.Proto,
		AppProto:    ev.AppProto,
		SignatureID: ev.Alert.SignatureID,
		Rev:         ev.Alert.Rev,
		Signature:   ev.Alert.Signature,
		Category:    ev.Alert.Category,
		Severity:    ev.Alert.Severity,
		FlowID:      ev.FlowID,
	}
	if t, err := time.Parse(eveTime, ev.Timestamp); err == nil {
		e.Time = t
	}
	return e, true
}

// idsLost reads, in the instance's namespace, the drops of the netlink
// socket bound to the IDS's nflog group: the copies the kernel couldn't
// queue to Suricata. ok is false while no socket is bound to it.
func idsLost(ns string) (lost uint64, ok bool) {
	_ = withNetns(ns, func() error {
		// thread-self: /proc/self/net is the process's namespace, not
		// this thread's.
		nflog, err := os.ReadFile("/proc/thread-self/net/netfilter/nfnetlink_log")
		if err != nil {
			return err
		}
		netlink, err := os.ReadFile("/proc/thread-self/net/netlink")
		if err != nil {
			return err
		}
		lost, ok = parseIDSLost(string(nflog), string(netlink), render.IDSLogGroup)
		return nil
	})
	return lost, ok
}

// netlinkNetfilter is NETLINK_NETFILTER, /proc/net/netlink's Eth column.
const netlinkNetfilter = 12

// parseIDSLost finds group's listener in nfnetlink_log (group number and
// peer port id, the first two columns) and that socket's Drops in
// /proc/net/netlink (columns sk Eth Pid Groups Rmem Wmem Dump Locks
// Drops Inode).
func parseIDSLost(nflog, netlink string, group int) (uint64, bool) {
	var portid string
	for line := range strings.Lines(nflog) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == strconv.Itoa(group) {
			portid = f[1]
			break
		}
	}
	if portid == "" {
		return 0, false
	}
	for line := range strings.Lines(netlink) {
		f := strings.Fields(line)
		if len(f) < 9 || f[1] != strconv.Itoa(netlinkNetfilter) || f[2] != portid {
			continue
		}
		n, err := strconv.ParseUint(f[8], 10, 64)
		return n, err == nil
	}
	return 0, false
}
