// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package agent is portitor-agent: it runs on the firewall as root,
// receives fwconfig documents from portitor-config over an authenticated TLS
// API, and makes the system match them.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abundo/portitor/internal/events"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

type Agent struct {
	cfg *Config
	run Runner
	log *OpLog
	// bg runs the background commands (endpoint re-resolving), which are
	// not part of an apply's log.
	bg    Runner
	dhcp  *dhcpManager
	dhcp6 *dhcp6Manager
	ddns  *dyndnsManager
	// tbroker updates the 6in4 tunnels' endpoints at the tunnel broker.
	tbroker *tunnelBrokerManager
	certs   *certManager
	proxies *acmeProxyManager
	// ovpn answers the OpenVPN servers' logins.
	ovpn *openvpnManager
	// vpnAuth checks the VPN servers' logins (OpenVPN, IPsec).
	vpnAuth *vpnAuth
	// ipsecRADIUS answers the IPsec remote-access password logins.
	ipsecRADIUS *ipsecRADIUS
	// ipsecCerts are the instances' IPsec certificates as last loaded into
	// charon, watched by ipsecCertLoop (a.mu).
	ipsecCerts map[string]ipsecCertWatch
	// radiusSecret is charon's and ipsecRADIUS's shared secret.
	radiusSecretOnce sync.Once
	radiusSecret     string
	pkts             *packetLog
	dnsq             *queryLog
	lldp             *lldpManager
	lists            *ipLists
	// vpnSets fills the rules' VPN user and role sets (vpnsets.go).
	vpnSets *vpnSets
	// blocklists keeps the DNS blocklists' zone files current.
	blocklists *dnsBlocklists
	// ids keeps the IDS ruleset current; idsLog the IDS alerts.
	ids *idsRuleset
	// vendors names the vendors of MAC addresses (macvendors.go).
	vendors *macVendors
	idsLog  *idsAlerts
	// integ checks the rendered files against what was written (integrity.go).
	integ *integrity
	// events are the firewall's events and open alarms (events.go).
	events *events.Store
	// defaultName is the applied document's default instance (a string),
	// read without a lock by eventInstance.
	defaultName atomic.Value
	tasks       *scheduler
	sys         *systemManager
	ha          *haManager
	gate        *gate
	// ddnsWant and tbWant are the applied DNS update clients and tunnel
	// broker accounts, which run on the active HA host only
	// (reconcileActive).
	ddnsWant []dyndnsItem
	tbWant   []tunnelBrokerItem
	// ddnsApplied is set once a document was applied: before, the DNS
	// update manager is paused, never told every client is gone.
	ddnsApplied bool
	// dhcpWant and dhcp6Want are the applied DHCP clients, which run on
	// the active HA host only: behind a closed gate they reach nothing. The
	// server knows the pair's shared MAC address, and the DUID is made from
	// it, so the host that opens gets the same lease. A closing host keeps
	// its address (Pause).
	dhcpWant  []dhcpKey
	dhcp6Want []dhcp6Key

	stopBg context.CancelFunc
	bgDone sync.WaitGroup

	mu        sync.Mutex // serialises apply / confirm / rollback
	applied   *fwconfig.Document
	pending   *pendingConfirm
	lastApply time.Time
	lastError string
	// shaped holds the HTB tree (htbTree) set up on each "<netns>/<dev>",
	// so an apply that changes nothing about it leaves it alone. Lost on
	// restart, which builds the trees once more.
	// repl sends the DHCP servers' leases to the HA standby (dhcprepl.go).
	repl   dhcpRepl
	shaped map[string]string
}

// pendingConfirm is an applied document that rolls back to Previous
// unless confirmed before Deadline.
type pendingConfirm struct {
	Generation int64              `json:"generation"`
	Deadline   time.Time          `json:"deadline"`
	Previous   *fwconfig.Document `json:"previous"`
	timer      *time.Timer
}

func New(cfg *Config) *Agent {
	a := &Agent{cfg: cfg, log: &OpLog{}}
	if cfg.DryRun {
		a.run = &DryRunner{Log: a.log}
	} else {
		a.run = &ExecRunner{Log: a.log}
	}
	a.dhcp = newDHCPManager(a.run, cfg.DryRun, filepath.Join(cfg.Paths.StateDir, "dhcp4"), a.onDHCPChange)
	a.dhcp6 = newDHCP6Manager(a.run, cfg.DryRun, filepath.Join(cfg.Paths.StateDir, "dhcp6"), a.onPDChange)
	a.ddns = newDyndnsManager(cfg.DryRun, filepath.Join(cfg.Paths.StateDir, "dyndns"))
	a.pkts = newPacketLog(cfg.DryRun)
	a.dnsq = newQueryLog(cfg.DryRun)
	a.lldp = newLLDPManager(cfg.DryRun)
	a.lists = newIPLists()
	a.vpnSets = newVPNSets()
	a.blocklists = newDNSBlocklists()
	a.ids = newIDSRuleset()
	a.vendors = newMACVendors(cfg.Paths.StateDir)
	a.idsLog = newIDSAlerts(cfg.DryRun)
	a.tasks = newScheduler(a.runTask)
	a.integ = newIntegrity(filepath.Join(cfg.Paths.StateDir, "integrity-rendered.json"),
		filepath.Join(cfg.Paths.StateDir, "integrity-baseline.json"), cfg.DryRun)
	// Updates and background work have runners of their own: their
	// commands are not part of an apply's log.
	if cfg.DryRun {
		a.sys = newSystemManager(&DryRunner{})
		a.bg = &DryRunner{}
	} else {
		a.sys = newSystemManager(&ExecRunner{})
		a.bg = &ExecRunner{}
	}
	a.events = newEvents(cfg)
	a.integ.alert = a.integrityEvent
	a.integ.updateJob = a.sys.upgradeJob
	a.sys.beforeUpgrade = a.integ.preUpdateCheck
	a.certs = newCertManager(cfg.DryRun, cfg.Paths, a.bg)
	a.certs.events, a.certs.eventInstance = a.events, a.eventInstance
	a.proxies = newACMEProxyManager(cfg.DryRun, cfg.Paths, a.certs)
	a.vpnAuth = newVPNAuth()
	a.vpnAuth.loadGroups(filepath.Join(cfg.Paths.StateDir, "vpn-groups.json"))
	a.ovpn = newOpenVPNManager(cfg.DryRun, a.bg, a.vpnAuth)
	a.ipsecRADIUS = newIPsecRADIUS(a.vpnAuth, a.ipsecRADIUSSecret)
	a.tbroker = newTunnelBrokerManager(cfg.DryRun, a.bg)
	a.gate = newGate(a.bg, filepath.Join(cfg.Paths.StateDir, "gate.json"))
	a.ha = newHAManager(a.gate, &watchdog{dry: cfg.DryRun, run: a.bg}, a.bg, filepath.Join(cfg.Paths.StateDir, "ha-term"))
	a.ha.events = a.events
	a.ha.onActive = a.onActiveChange
	a.ha.onTakeover = a.onTakeover
	a.ha.onLoose = a.onGateLoose
	a.certs.standby = a.ha.isStandby
	a.ha.syncCerts = a.syncCertificates
	return a
}

func (a *Agent) appliedFile() string  { return filepath.Join(a.cfg.Paths.StateDir, "applied.json") }
func (a *Agent) rollbackFile() string { return filepath.Join(a.cfg.Paths.StateDir, "rollback.json") }

// Start restores state after a (re)boot: if a change was awaiting
// confirmation when the agent stopped, the previous config is restored;
// otherwise the last applied config is re-applied.
func (a *Agent) Start(ctx context.Context) error {
	// 0711: BIND (running as its own user) must traverse into its zone
	// directories below; the agent's own state files are 0600.
	if err := os.MkdirAll(a.cfg.Paths.StateDir, 0o711); err != nil {
		return err
	}
	for _, p := range programStatus(nil) {
		if p.Path == "" {
			slog.Warn("program not installed", "program", p.Name, "purpose", p.Purpose)
		}
	}
	bgCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	a.stopBg = cancel
	a.bgDone.Add(1)
	go func() {
		defer a.bgDone.Done()
		a.resolveLoop(bgCtx)
	}()
	a.bgDone.Add(1)
	go func() {
		defer a.bgDone.Done()
		a.ha.loop(bgCtx)
	}()
	a.bgDone.Add(1)
	go func() {
		defer a.bgDone.Done()
		a.ipsecCertLoop(bgCtx)
	}()
	a.bgDone.Add(1)
	go func() {
		defer a.bgDone.Done()
		a.vpnSetLoop(bgCtx)
	}()
	a.bgDone.Add(1)
	go func() {
		defer a.bgDone.Done()
		a.conditionLoop(bgCtx)
	}()
	a.bgDone.Add(1)
	go func() {
		defer a.bgDone.Done()
		a.integrityLoop(bgCtx)
	}()

	a.mu.Lock()
	defer a.mu.Unlock()

	var pending pendingConfirm
	if err := readJSON(a.rollbackFile(), &pending); err == nil {
		slog.Warn("unconfirmed change found at startup; rolling back", "generation", pending.Generation)
		if pending.Previous != nil {
			exp := pending.Previous.Expand()
			a.ha.boot(ctx, pending.Previous.HA, gateDevices(&exp), gateCover(&exp))
			// The file stays until the previous config is back, so a
			// failed restore is tried again at the next start.
			if err := a.applyLocked(ctx, *pending.Previous); err != nil {
				a.lastError = "startup rollback: " + err.Error()
				a.applyFailed(pending.Previous.Generation, "restoring it at start", err)
				return fmt.Errorf("startup rollback: %w", err)
			}
			a.log.Take()
			return a.removeRollback()
		}
		// No previous config: stay with the applied one below.
		if err := a.removeRollback(); err != nil {
			return err
		}
	}

	var doc fwconfig.Document
	if err := readJSON(a.appliedFile(), &doc); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			slog.Info("no applied configuration yet; waiting for portitor-config")
			return nil
		}
		return err
	}
	// Closed before anything else: a restarted agent has lost its leases.
	exp := doc.Expand()
	a.ha.boot(ctx, doc.HA, gateDevices(&exp), gateCover(&exp))
	slog.Info("re-applying last configuration", "generation", doc.Generation)
	if err := a.applyLocked(ctx, doc); err != nil {
		a.lastError = err.Error()
		a.applyFailed(doc.Generation, "applying it at start", err)
		return err
	}
	a.log.Take()
	return nil
}

func (a *Agent) Stop() {
	// Closed first: the watchdog is fed by the loop stopped below.
	a.ha.shutdown()
	if a.stopBg != nil {
		a.stopBg()
		a.bgDone.Wait()
	}
	a.tasks.Stop()
	a.lists.Stop()
	a.blocklists.Stop()
	a.ids.Stop()
	a.vendors.Stop()
	a.idsLog.Stop()
	a.ddns.Stop()
	a.tbroker.Stop()
	a.proxies.Stop()
	a.ovpn.Stop()
	a.ipsecRADIUS.Stop()
	a.certs.Stop()
	a.pkts.Stop()
	a.dnsq.Stop()
	a.lldp.Stop()
	a.dhcp.Stop()
	a.dhcp6.Stop()
}

// renderOptions are the options to render doc with: its NICs' names
// follow the document (FollowNICNames).
func (a *Agent) renderOptions(doc *fwconfig.Document) render.Options {
	return render.Options{
		Paths:       a.cfg.Paths,
		Units:       a.cfg.Units,
		AntiLockout: a.cfg.antiLockout(),
		DHCPDNS:     a.dhcp.DNSServers(),
		Delegated:   a.dhcp6.Prefixes(),
		IPsecRADIUS: a.ipsecRADIUSSecret(),
		NICNames:    FollowNICNames(a.nicNames(), doc),
	}
}

func (a *Agent) Render(doc fwconfig.Document) (*RenderResult, error) {
	b, err := render.Render(doc, a.renderOptions(&doc))
	if err != nil {
		return nil, err
	}
	res := &RenderResult{Files: b.Redacted(), Current: []render.File{}, Rulesets: map[string]string{}}
	paths := a.cfg.Paths
	a.mu.Lock()
	applied := a.applied
	a.mu.Unlock()
	if applied != nil {
		if cur, err := render.Render(*applied, a.renderOptions(applied)); err == nil {
			res.Current = cur.Redacted()
		}
		for i := range applied.Instances {
			res.Rulesets[applied.Instances[i].Name] = paths.Files(&applied.Instances[i]).Nftables
		}
	}
	for i := range doc.Instances {
		res.Rulesets[doc.Instances[i].Name] = paths.Files(&doc.Instances[i]).Nftables
	}
	return res, nil
}

// Apply makes the system match doc. With confirmTimeout > 0 the change
// is rolled back automatically unless Confirm is called in time - the
// safety net for rules that cut off the management connection.
func (a *Agent) Apply(ctx context.Context, doc fwconfig.Document, confirmTimeout time.Duration) (*ApplyResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.log.Take()

	// The rollback target is the last confirmed config: a second apply
	// while one is pending does not move it.
	previous := a.applied
	if a.pending != nil {
		previous = a.pending.Previous
	}
	confirm := confirmTimeout > 0 && previous != nil
	var p *pendingConfirm
	if confirm {
		// Journal the rollback target before anything changes: a crash
		// during or after the apply then rolls back at the next start.
		// Without it there is no safety net, so don't apply.
		p = &pendingConfirm{Generation: doc.Generation, Deadline: time.Now().Add(confirmTimeout), Previous: previous}
		if err := writeJSON(a.rollbackFile(), p, 0o600); err != nil {
			return nil, fmt.Errorf("persist rollback state: %w", err)
		}
	}
	if a.pending != nil {
		a.pending.timer.Stop()
		a.pending = nil
	}

	res := &ApplyResult{Generation: doc.Generation}
	err := a.applyLocked(ctx, doc)
	if err != nil {
		a.lastError = err.Error()
		a.applyFailed(doc.Generation, "", err)
		if previous == nil {
			// Nothing to go back to; no rollback file was written.
			res.Log = a.log.Take()
			return res, err
		}
		a.log.Infof("apply failed, restoring generation %d: %v", previous.Generation, err)
		if rerr := a.applyLocked(ctx, *previous); rerr != nil {
			// The rollback file, if any, stays: the next start tries
			// again. Without one, applied.json still holds previous.
			res.RollbackErrors = rerr.Error()
			a.lastError = fmt.Sprintf("%v; restoring generation %d failed: %v", err, previous.Generation, rerr)
		} else {
			res.RolledBack = true
			if rerr := a.removeRollback(); rerr != nil {
				res.RollbackErrors = rerr.Error()
			}
		}
		res.Log = a.log.Take()
		return res, err
	}
	a.lastError = ""

	if confirm {
		gen := doc.Generation
		p.timer = time.AfterFunc(confirmTimeout, func() { a.confirmTimeout(gen) })
		a.pending = p
		res.ConfirmBy = &p.Deadline
		a.log.Infof("generation %d applied; confirm before %s or it is rolled back", gen, p.Deadline.Format(time.RFC3339))
	} else {
		if err := a.removeRollback(); err != nil {
			// A leftover file would roll this config back at the next
			// start.
			res.Log = a.log.Take()
			return res, err
		}
		a.log.Infof("generation %d applied", doc.Generation)
	}
	res.Log = a.log.Take()
	return res, nil
}

// removeRollback removes the rollback file, which marks a change as not
// confirmed yet, and makes the removal durable.
func (a *Agent) removeRollback() error {
	if err := os.Remove(a.rollbackFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove rollback state: %w", err)
	}
	return syncDir(filepath.Dir(a.rollbackFile()))
}

func (a *Agent) Confirm(generation int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		return errors.New("nothing to confirm")
	}
	if a.pending.Generation != generation {
		return fmt.Errorf("pending generation is %d, not %d", a.pending.Generation, generation)
	}
	// Until the file is gone a restart would roll back, so the change
	// stays pending if it can't be removed.
	if err := a.removeRollback(); err != nil {
		return err
	}
	a.pending.timer.Stop()
	a.pending = nil
	slog.Info("configuration confirmed", "generation", generation)
	return nil
}

// Rollback restores the pre-change config of a pending apply now.
func (a *Agent) Rollback(ctx context.Context) (*ApplyResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil {
		return nil, errors.New("nothing to roll back")
	}
	return a.rollbackLocked(ctx)
}

func (a *Agent) confirmTimeout(generation int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == nil || a.pending.Generation != generation {
		return
	}
	slog.Warn("change not confirmed in time; rolling back", "generation", generation)
	if _, err := a.rollbackLocked(context.Background()); err != nil {
		slog.Error("rollback failed", "err", err)
		a.applyFailed(a.pending.Previous.Generation, "rolling back to it", err)
	} else {
		a.events.Raise("apply.rolled-back", "", "", fmt.Sprintf("Generation %d was not confirmed in time and was rolled back", generation),
			map[string]string{"generation": strconv.FormatInt(generation, 10)})
	}
}

// rollbackRetry is how long a failed rollback waits before it is tried
// again.
const rollbackRetry = time.Minute

// rollbackLocked restores the previous config of the pending change. If
// that fails, the change stays pending (and its rollback file stays), and
// the rollback is tried again after rollbackRetry.
func (a *Agent) rollbackLocked(ctx context.Context) (*ApplyResult, error) {
	p := a.pending
	p.timer.Stop()
	a.log.Take()
	err := a.applyLocked(ctx, *p.Previous)
	if err == nil {
		err = a.removeRollback()
	}
	res := &ApplyResult{Generation: p.Previous.Generation, Log: a.log.Take()}
	if err != nil {
		res.RollbackErrors = err.Error()
		a.lastError = "rollback: " + err.Error()
		gen := p.Generation
		p.timer = time.AfterFunc(rollbackRetry, func() { a.confirmTimeout(gen) })
		return res, err
	}
	a.pending = nil
	res.RolledBack = true
	a.lastError = fmt.Sprintf("generation %d was rolled back to %d", p.Generation, p.Previous.Generation)
	return res, nil
}

// onDHCPChange re-renders an instance's BIND config, and the host's
// resolv.conf, when the DNS servers learned by DHCP change.
func (a *Agent) onDHCPChange(instance string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.applied == nil {
		return
	}
	in := a.applied.Instance(instance)
	if in == nil {
		return
	}
	named := in.DNS.Enabled && in.DNS.ForwardMode != fwconfig.ForwardOff &&
		(in.DNS.Upstream == fwconfig.UpstreamDHCP || in.DNS.ForwardFromDHCP)
	resolver := in.Default && in.Resolver != nil && in.Resolver.DHCPInterface != ""
	if !named && !resolver {
		return
	}
	b, err := render.Render(*a.applied, a.renderOptions(a.applied))
	if err != nil {
		return
	}
	files := a.cfg.Paths.Files(in)
	if resolver {
		// Nothing to write (no servers yet): the file stays as it is.
		if f := b.File(files.ResolvConf); f != nil {
			if _, err := a.writeFile(*f); err != nil {
				slog.Error("update resolv.conf", "err", err)
			}
		}
	}
	if named {
		if f := b.File(files.NamedConf); f != nil {
			changed, err := a.writeFile(*f)
			if err != nil {
				slog.Error("update named.conf", "err", err)
			} else if changed {
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				_, _ = a.run.Run(ctx, "", "systemctl", "reload-or-restart", a.cfg.Units.Named(in))
			}
		}
	}
	a.integ.save()
	a.log.Take()
}

// onPDChange applies the current document again when a prefix delegated
// to an instance changes: the delegated addresses, and the router
// advertisements and DNS built on them, move to the new prefix.
func (a *Agent) onPDChange(instance string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.applied == nil {
		return
	}
	if in := a.applied.Instance(instance); in == nil || !in.UsesDelegated() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	a.log.Infof("delegated prefix of instance %s changed, applying generation %d again", instance, a.applied.Generation)
	if err := a.applyLocked(ctx, *a.applied); err != nil {
		slog.Error("apply after delegated prefix change", "instance", instance, "err", err)
		a.lastError = err.Error()
		a.applyFailed(a.applied.Generation, "applying it again after a new delegated prefix", err)
	}
	a.log.Take()
}

// onGateLoose applies the current document again after the gate check
// closed devices that had been made again or moved back: they lost their
// addresses and routes, and a standby must not take over without them.
func (a *Agent) onGateLoose() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.applied == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	a.log.Infof("the gate had lost interfaces, applying generation %d again", a.applied.Generation)
	if err := a.applyLocked(ctx, *a.applied); err != nil {
		slog.Error("apply after the gate lost interfaces", "err", err)
		a.lastError = err.Error()
		a.applyFailed(a.applied.Generation, "applying it again after the gate lost interfaces", err)
	}
	a.log.Take()
}

// applyFailed raises apply.failed for generation; doing says what the
// apply was for ("" a new configuration).
func (a *Agent) applyFailed(generation int64, doing string, err error) {
	msg := fmt.Sprintf("Generation %d could not be applied: %v", generation, err)
	if doing != "" {
		msg = fmt.Sprintf("Generation %d failed %s: %v", generation, doing, err)
	}
	a.events.Raise("apply.failed", "", "", msg, map[string]string{"generation": strconv.FormatInt(generation, 10)})
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func writeJSON(path string, v any, mode os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(path, data, mode)
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncDir makes a rename or removal in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
