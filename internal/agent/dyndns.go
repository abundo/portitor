// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/abundo/portitor/internal/dyndns"
	"github.com/abundo/portitor/internal/fwconfig"
)

type dyndnsKey struct{ instance, name string }

// dyndnsItem is a client as the applied document declares it.
type dyndnsItem struct {
	instance, netns string
	cfg             fwconfig.DynDNS
}

// dyndnsManager runs one DNS update client per DynDNS entry. RFC 2136
// updates are sent from its instance's network namespace.
//
// The RRsets a client wrote are kept in a file per client and place (its
// nameserver or provider and zone, dyndnsPlace) under dir, so those taken
// out of the configuration are deleted: by the client while it runs, and
// for a client taken out or moved to another place by a cleanup with the
// settings it had (cleanup), retried until it succeeds. An RRset another
// applied client configures at the same place is never deleted.
type dyndnsManager struct {
	dryRun bool
	dir    string // "": the RRsets written are not kept

	mu       sync.Mutex
	clients  map[dyndnsKey]*dyndnsRun
	janitors map[string]*dyndnsJanitor // by state file
	wg       sync.WaitGroup

	claimMu sync.RWMutex
	claims  map[string]map[dyndns.RRKey]dyndnsKey // place → RRset → client

	fileMu sync.Mutex // the state files
}

type dyndnsRun struct {
	item   dyndnsItem
	cancel context.CancelFunc
	// client is nil when it was not started (dry-run, bad config); state
	// and err say why.
	client     *dyndns.Client
	state, err string
}

type dyndnsJanitor struct{ cancel context.CancelFunc }

// dyndnsState is a state file: the RRsets a client wrote at a place, with
// the settings to delete them.
type dyndnsState struct {
	Instance string          `json:"instance"`
	Netns    string          `json:"netns"`
	Config   fwconfig.DynDNS `json:"config"`
	Records  []dyndns.RRKey  `json:"records"`
}

func newDyndnsManager(dryRun bool, dir string) *dyndnsManager {
	return &dyndnsManager{dryRun: dryRun, dir: dir, clients: map[dyndnsKey]*dyndnsRun{}, janitors: map[string]*dyndnsJanitor{}}
}

// dyndnsPlace names where a client's records are: the provider and its
// zone, or the nameserver and zone. Credentials are left out: new ones
// for the same place take its records over.
func dyndnsPlace(d fwconfig.DynDNS) string {
	provider := d.Provider
	if p := fwconfig.FindDNSProvider(d.Provider); p != nil {
		provider = p.Name
	}
	server := ""
	if provider == fwconfig.ProviderRFC2136 {
		server = d.Server
		if s, err := fwconfig.DynDNSServer(d.Server); err == nil {
			server = s
		}
	}
	return provider + " " + server + " " + dns.Fqdn(strings.ToLower(d.Zone))
}

func (m *dyndnsManager) stateFile(k dyndnsKey, place string) string {
	h := sha256.Sum256([]byte(k.instance + "\x00" + k.name + "\x00" + place))
	return filepath.Join(m.dir, hex.EncodeToString(h[:12])+".json")
}

// saveState writes the RRsets written, or removes the file when there are
// none; not once ctx is done, so a stopped client never writes over the
// file its successor read.
func (m *dyndnsManager) saveState(ctx context.Context, file string, st dyndnsState) error {
	m.fileMu.Lock()
	defer m.fileMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(st.Records) == 0 {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeJSON(file, st, 0o600)
}

func (m *dyndnsManager) loadState(file string) (dyndnsState, error) {
	m.fileMu.Lock()
	defer m.fileMu.Unlock()
	var st dyndnsState
	err := readJSON(file, &st)
	return st, err
}

// claimed reports an RRset that a client other than self configures at
// place.
func (m *dyndnsManager) claimed(place string, self dyndnsKey) func(dyndns.RRKey) bool {
	return func(r dyndns.RRKey) bool {
		m.claimMu.RLock()
		defer m.claimMu.RUnlock()
		o, ok := m.claims[place][r]
		return ok && o != self
	}
}

// Reconcile starts clients for new entries, restarts changed ones and
// stops removed ones, whose RRsets are then deleted. Unchanged clients
// keep running. want is the applied document's whole list.
func (m *dyndnsManager) Reconcile(want []dyndnsItem) {
	m.mu.Lock()
	defer m.mu.Unlock()
	claims := map[string]map[dyndns.RRKey]dyndnsKey{}
	wantFiles := map[string]bool{}
	for _, it := range want {
		k, place := dyndnsKey{it.instance, it.cfg.Name}, dyndnsPlace(it.cfg)
		if cfg, err := dyndns.NewConfig(it.cfg); err == nil {
			if claims[place] == nil {
				claims[place] = map[dyndns.RRKey]dyndnsKey{}
			}
			for _, r := range cfg.Keys() {
				claims[place][r] = k
			}
		}
		wantFiles[m.stateFile(k, place)] = true
	}
	m.claimMu.Lock()
	m.claims = claims
	m.claimMu.Unlock()
	// A client back at its place takes its records over from the cleanup.
	for f, j := range m.janitors {
		if wantFiles[f] {
			j.cancel()
			delete(m.janitors, f)
		}
	}

	keep := map[dyndnsKey]bool{}
	for _, it := range want {
		k := dyndnsKey{it.instance, it.cfg.Name}
		keep[k] = true
		if r, ok := m.clients[k]; ok {
			if reflect.DeepEqual(r.item, it) {
				continue
			}
			r.cancel()
		}
		m.clients[k] = m.start(it)
	}
	for k, r := range m.clients {
		if !keep[k] {
			r.cancel()
			delete(m.clients, k)
		}
	}

	if m.dryRun || m.dir == "" {
		return
	}
	files, err := filepath.Glob(filepath.Join(m.dir, "*.json"))
	if err != nil {
		slog.Error("dyndns state", "err", err)
		return
	}
	for _, f := range files {
		if !wantFiles[f] && m.janitors[f] == nil {
			m.cleanup(f)
		}
	}
}

// Pause stops every client and cleanup, deleting nothing: an HA standby,
// or no document applied yet.
func (m *dyndnsManager) Pause() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, r := range m.clients {
		r.cancel()
		delete(m.clients, k)
	}
	for f, j := range m.janitors {
		j.cancel()
		delete(m.janitors, f)
	}
}

func (m *dyndnsManager) Stop() {
	m.Pause()
	m.wg.Wait()
}

func (m *dyndnsManager) start(it dyndnsItem) *dyndnsRun {
	ctx, cancel := context.WithCancel(context.Background())
	r := &dyndnsRun{item: it, cancel: cancel}
	log := slog.With("instance", it.instance, "dyndns", it.cfg.Name, "interface", it.cfg.Interface)
	if m.dryRun {
		log.Info("dry-run: not starting DNS update client")
		r.state = "dry-run"
		return r
	}
	cfg, err := dyndns.NewConfig(it.cfg)
	if err != nil {
		log.Error("DNS update client", "err", err)
		r.state, r.err = "error", err.Error()
		return r
	}
	// A provider's API is called from the host, like IP list downloads.
	env := instanceDNSEnv(it.netns)
	env.Addrs = func() (net.IP, net.IP, error) { return globalAddrs(it.netns, it.cfg.Interface) }
	env.Log = log
	if m.dir != "" {
		k, place := dyndnsKey{it.instance, it.cfg.Name}, dyndnsPlace(it.cfg)
		file := m.stateFile(k, place)
		st, err := m.loadState(file)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Error("dyndns state", "err", err)
		}
		env.Owned = st.Records
		env.SaveOwned = func(recs []dyndns.RRKey) error {
			return m.saveState(ctx, file, dyndnsState{Instance: it.instance, Netns: it.netns, Config: it.cfg, Records: recs})
		}
		env.Claimed = m.claimed(place, k)
	}
	client, err := dyndns.New(cfg, env)
	if err != nil {
		log.Error("DNS update client", "err", err)
		r.state, r.err = "error", err.Error()
		return r
	}
	r.client = client
	changed := make(chan struct{}, 1)
	m.wg.Add(2)
	go func() {
		defer m.wg.Done()
		watchAddrs(ctx, it.netns, it.cfg.Interface, changed, log)
	}()
	go func() {
		defer m.wg.Done()
		r.client.Run(ctx, changed)
	}()
	return r
}

// cleanup deletes the RRsets of a state file no applied client has, with
// the settings it was written with, retrying until it succeeds; m.mu held.
// A namespace that is gone (its instance removed) sends from the host.
func (m *dyndnsManager) cleanup(file string) {
	st, err := m.loadState(file)
	if err != nil {
		slog.Error("dyndns state", "file", file, "err", err)
		return
	}
	k := dyndnsKey{st.Instance, st.Config.Name}
	log := slog.With("instance", st.Instance, "dyndns", st.Config.Name, "cleanup", true)
	cfg, err := dyndns.NewConfig(st.Config)
	if err != nil {
		log.Error("dyndns cleanup", "err", err)
		return
	}
	ns := st.Netns
	if ns != "" {
		if h, err := netns.GetFromName(ns); err != nil {
			ns = ""
		} else {
			h.Close()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	env := instanceDNSEnv(ns)
	env.Log = log
	env.Owned = st.Records
	env.SaveOwned = func(recs []dyndns.RRKey) error {
		s := st
		s.Records = recs
		return m.saveState(ctx, file, s)
	}
	env.Claimed = m.claimed(dyndnsPlace(st.Config), k)
	client, err := dyndns.New(cfg, env)
	if err != nil {
		cancel()
		log.Error("dyndns cleanup", "err", err)
		return
	}
	j := &dyndnsJanitor{cancel: cancel}
	m.janitors[file] = j
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		delay := 10 * time.Second
		for {
			err := client.Cleanup(ctx)
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				st.Records = nil
				err = m.saveState(ctx, file, st)
			}
			if err == nil {
				m.mu.Lock()
				if m.janitors[file] == j {
					delete(m.janitors, file)
				}
				m.mu.Unlock()
				return
			}
			log.Error("dyndns cleanup failed", "err", err, "retry_in", delay)
			if !sleepCtx(ctx, delay) {
				return
			}
			delay = min(2*delay, time.Hour)
		}
	}()
}

// Status returns every client's state, by instance and name.
func (m *dyndnsManager) Status() []DynDNSStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]DynDNSStatus, 0, len(m.clients))
	for k, r := range m.clients {
		s := DynDNSStatus{Instance: k.instance, Name: k.name, Interface: r.item.cfg.Interface}
		if r.client != nil {
			s.Status = r.client.Status()
		} else {
			s.State, s.LastError = r.state, r.err
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b DynDNSStatus) int {
		if c := strings.Compare(a.Instance, b.Instance); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// globalAddrs returns the first usable global IPv4 and IPv6 address of an
// interface in a namespace. Tentative, failed and deprecated IPv6
// addresses are skipped, so a renumbered prefix is published once the new
// address is usable.
func globalAddrs(nsName, iface string) (net.IP, net.IP, error) {
	h, err := netlinkHandle(nsName)
	if err != nil {
		return nil, nil, err
	}
	defer h.Close()
	link, err := h.LinkByName(iface)
	if err != nil {
		return nil, nil, err
	}
	addrs, err := h.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return nil, nil, err
	}
	var v4, v6 net.IP
	for _, a := range addrs {
		if !a.IP.IsGlobalUnicast() || a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_DEPRECATED) != 0 {
			continue
		}
		if ip4 := a.IP.To4(); ip4 != nil {
			if v4 == nil {
				v4 = ip4
			}
		} else if v6 == nil {
			v6 = a.IP
		}
	}
	return v4, v6, nil
}

func netlinkHandle(nsName string) (*netlink.Handle, error) {
	if nsName == "" {
		return netlink.NewHandle(unix.NETLINK_ROUTE)
	}
	ns, err := netns.GetFromName(nsName)
	if err != nil {
		return nil, err
	}
	defer ns.Close()
	return netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
}

// watchAddrs signals changed on every address change of iface in the
// namespace until ctx is done, subscribing again when the subscription
// fails.
func watchAddrs(ctx context.Context, nsName, iface string, changed chan<- struct{}, log *slog.Logger) {
	for {
		err := subscribeAddrs(ctx, nsName, iface, changed)
		if ctx.Err() != nil {
			return
		}
		log.Warn("dyndns address events", "err", err)
		if !sleepCtx(ctx, 5*time.Second) {
			return
		}
		notify(changed) // events may have been missed
	}
}

func subscribeAddrs(ctx context.Context, nsName, iface string, changed chan<- struct{}) error {
	h, err := netlinkHandle(nsName)
	if err != nil {
		return err
	}
	defer h.Close()
	var opts netlink.AddrSubscribeOptions
	if nsName != "" {
		ns, err := netns.GetFromName(nsName)
		if err != nil {
			return err
		}
		opts.Namespace = &ns
	}
	updates := make(chan netlink.AddrUpdate)
	done := make(chan struct{})
	err = netlink.AddrSubscribeWithOptions(updates, done, opts)
	if opts.Namespace != nil {
		opts.Namespace.Close() // only needed to open the socket
	}
	if err != nil {
		return err
	}
	defer func() {
		close(done)
		for range updates { // the reader closes it when it stops
		}
	}()
	// iface's index, looked up again for events of other indexes: the
	// interface may be created (again) after the subscription.
	index := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case u, ok := <-updates:
			if !ok {
				return errors.New("subscription closed")
			}
			if u.LinkIndex != index {
				link, err := h.LinkByName(iface)
				if err != nil || link.Attrs().Index != u.LinkIndex {
					continue
				}
				index = u.LinkIndex
			}
			notify(changed)
		}
	}
}

func notify(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// instanceDNSEnv is how a DNS update client, or a certificate's DNS-01
// challenge, reaches its nameserver: a provider's API is called from the
// host, like IP list downloads, and an RFC 2136 nameserver from the
// instance, through its routes and firewall (a name resolved there too).
func instanceDNSEnv(netns string) dyndns.Env {
	return dyndns.Env{
		Exchange: func(c *dns.Client, msg *dns.Msg, addr string) (resp *dns.Msg, err error) {
			err = withNetns(netns, func() error {
				var e error
				resp, _, e = c.Exchange(msg, addr)
				return e
			})
			return resp, err
		},
		Resolve: func(ctx context.Context, host string) (netip.Addr, error) {
			if len(host) > 253 || !dnsName.MatchString(host) {
				return netip.Addr{}, fmt.Errorf("%q is not a DNS name", host)
			}
			return resolveName(ctx, netns, host, "")
		},
	}
}
