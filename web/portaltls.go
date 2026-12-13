// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"crypto/tls"
	"log/slog"
	"os"
	"sync"
	"time"
)

// followCert serves portitor-manager's HTTPS on the manager's host
// (dev/design-manager-host.md, part 3): the certificate portitor-config on
// the same host has chosen under Settings, from the file it keeps it in
// (tls-certificate.pem in its data directory, chain and key; tlsCert), or
// tls_cert while there is none. A changed file is read again at most every
// followCheck; one that doesn't parse keeps what is served.
type followCert struct {
	path     string
	fallback *tls.Certificate

	mu      sync.Mutex
	checked time.Time
	mod     time.Time
	size    int64
	cur     *tls.Certificate
}

const followCheck = 10 * time.Second

func newFollowCert(path string, fallback *tls.Certificate) *followCert {
	return &followCert{path: path, fallback: fallback}
}

func (f *followCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now := time.Now(); now.Sub(f.checked) >= followCheck {
		f.checked = now
		f.reload()
	}
	if f.cur != nil {
		return f.cur, nil
	}
	return f.fallback, nil
}

// reload reads the file when it changed; a file gone means none is chosen.
func (f *followCert) reload() {
	st, err := os.Stat(f.path)
	if err != nil {
		if f.cur != nil {
			slog.Info("portitor-manager: certificate gone, serving tls_cert", "file", f.path)
		}
		f.cur, f.mod, f.size = nil, time.Time{}, 0
		return
	}
	if f.cur != nil && st.ModTime().Equal(f.mod) && st.Size() == f.size {
		return
	}
	data, err := os.ReadFile(f.path)
	if err == nil {
		var c tls.Certificate
		if c, err = tls.X509KeyPair(data, data); err == nil {
			f.cur, f.mod, f.size = &c, st.ModTime(), st.Size()
			slog.Info("portitor-manager: serving portitor-config's certificate", "file", f.path)
			return
		}
	}
	slog.Warn("portitor-manager: reading the certificate to follow", "file", f.path, "err", err)
}
