// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/abundo/portitor/internal/buildinfo"
	"github.com/abundo/portitor/internal/dnsblocklist"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/iplist"
	"github.com/abundo/portitor/internal/oui"
)

const macVendorsTimeout = 5 * time.Minute

// macVendors is the MAC address → vendor table the agent adds to the
// answers that show MAC addresses (neighbours, LLDP, DHCP leases, NICs).
// It is downloaded (oui.DefaultURL) by a task of kind
// fwconfig.TaskMACVendors, and on apply when such a task exists and it
// never was; <state_dir>/mac-vendors keeps the file and its validator, read
// at start.
type macVendors struct {
	dir   string
	fetch func(ctx context.Context, url string, cond dnsblocklist.Validator, tmpDir string) (*os.File, dnsblocklist.Validator, error)

	mu       sync.RWMutex
	db       *oui.DB
	meta     macVendorsMeta
	fetching bool
	loaded   sync.Once
	wg       sync.WaitGroup
	ctx      context.Context
	stop     context.CancelFunc
}

type macVendorsMeta struct {
	URL       string                 `json:"url"`
	Updated   time.Time              `json:"updated"`
	Validator dnsblocklist.Validator `json:"validator"`
}

func newMACVendors(stateDir string) *macVendors {
	client := &http.Client{Timeout: macVendorsTimeout, CheckRedirect: iplist.CheckRedirect}
	ctx, stop := context.WithCancel(context.Background())
	return &macVendors{
		dir: filepath.Join(stateDir, "mac-vendors"),
		fetch: func(ctx context.Context, url string, cond dnsblocklist.Validator, tmpDir string) (*os.File, dnsblocklist.Validator, error) {
			return dnsblocklist.Download(ctx, client, url, cond, "portitor-agent/"+buildinfo.Version, tmpDir, oui.MaxSize)
		},
		ctx:  ctx,
		stop: stop,
	}
}

func (m *macVendors) Stop() {
	if m == nil {
		return
	}
	m.stop()
	m.wg.Wait()
}

func (m *macVendors) file() string     { return filepath.Join(m.dir, "manuf") }
func (m *macVendors) metaFile() string { return filepath.Join(m.dir, "mac-vendors.json") }

// load reads the kept file, once.
func (m *macVendors) load() {
	m.loaded.Do(func() {
		var meta macVendorsMeta
		_ = readJSON(m.metaFile(), &meta)
		f, err := os.Open(m.file())
		if err != nil {
			return
		}
		defer f.Close()
		db, err := oui.Parse(f)
		if err != nil {
			slog.Warn("MAC vendors: kept file unreadable", "err", err)
			return
		}
		m.mu.Lock()
		m.db, m.meta = db, meta
		m.mu.Unlock()
	})
}

// Lookup is the vendor of a MAC address, "" when unknown.
func (m *macVendors) Lookup(mac string) string {
	if m == nil || mac == "" {
		return ""
	}
	m.load()
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.db.Lookup(mac)
}

// reconcile downloads the table in the background when the applied
// document has a task for it and it was never downloaded.
func (m *macVendors) reconcile(tasks []fwconfig.Task) {
	if m == nil || !slices.ContainsFunc(tasks, func(t fwconfig.Task) bool { return t.Kind == fwconfig.TaskMACVendors }) {
		return
	}
	m.load()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.db != nil || m.fetching {
		return
	}
	m.fetching = true
	m.wg.Go(func() { _ = m.download(m.ctx) })
}

// Refresh downloads the table now and waits for it: a task of kind
// fwconfig.TaskMACVendors.
func (m *macVendors) Refresh(ctx context.Context) error {
	m.load()
	m.mu.Lock()
	if m.fetching {
		m.mu.Unlock()
		return errBusy{"the MAC vendors are being downloaded"}
	}
	m.fetching = true
	m.mu.Unlock()
	return m.download(ctx)
}

// download gets the file (m.fetching is set), with a conditional request
// when it has one, and takes it when it parses.
func (m *macVendors) download(ctx context.Context) error {
	defer func() {
		m.mu.Lock()
		m.fetching = false
		m.mu.Unlock()
	}()
	m.mu.RLock()
	meta := m.meta
	have := m.db != nil
	m.mu.RUnlock()
	var cond dnsblocklist.Validator
	if have && meta.URL == oui.DefaultURL {
		cond = meta.Validator
	}
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return err
	}
	dctx, cancel := context.WithTimeout(ctx, macVendorsTimeout)
	f, v, err := m.fetch(dctx, oui.DefaultURL, cond, m.dir)
	cancel()
	if err != nil {
		slog.Warn("MAC vendors download failed", "err", err)
		return err
	}
	meta = macVendorsMeta{URL: oui.DefaultURL, Updated: time.Now(), Validator: v}
	if f == nil { // not modified
		m.mu.Lock()
		m.meta = meta
		m.mu.Unlock()
		return writeJSON(m.metaFile(), meta, 0o644)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	db, err := oui.Parse(f)
	if err != nil {
		return errors.New("MAC vendors: " + err.Error())
	}
	if err := f.Chmod(0o644); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), m.file()); err != nil {
		return err
	}
	m.mu.Lock()
	m.db, m.meta = db, meta
	m.mu.Unlock()
	slog.Info("MAC vendors downloaded", "prefixes", db.Len())
	return writeJSON(m.metaFile(), meta, 0o644)
}
