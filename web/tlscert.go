// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
)

// certAgent is the part of the agent client the web certificate uses.
type certAgent interface {
	Certificate(ctx context.Context, instance, name string) (*agentapi.CertificateFiles, error)
}

// tlsCert serves HTTPS for portitor-manager: the certificate chosen under
// Settings (Portitor web, settings.web_certificate_id), fetched from the
// agent, or tls_cert while none is chosen or fetched yet. The last one
// fetched is kept in the data directory (0600), so a restart while the agent
// is unreachable still has it.
type tlsCert struct {
	s     *Server
	cache string
	kick  chan struct{}

	mu       sync.Mutex
	cur      *tls.Certificate
	pem      []byte // chain + key of cur, as cached
	fallback *tls.Certificate
}

// PinnedServerName is the TLS server name a client that pins
// portitor-config's tls_cert asks for (portitor-manager, the HA peer).
const PinnedServerName = "portitor-config.invalid"

const (
	tlsCertRefresh = time.Hour
	tlsCertRetry   = time.Minute
)

func (s *Server) newTLSCert(fallback *tls.Certificate) *tlsCert {
	t := &tlsCert{s: s, fallback: fallback, kick: make(chan struct{}, 1),
		cache: filepath.Join(s.cfg.Dir(), "tls-certificate.pem")}
	if st, err := s.settings(); err == nil && st.WebCertificateID != nil {
		if data, err := os.ReadFile(t.cache); err == nil {
			if err := t.set(data); err != nil {
				slog.Warn("web certificate: ignoring the cached certificate", "file", t.cache, "err", err)
			}
		}
	}
	return t
}

// set parses chain + key (PEM, one after the other) and makes them current.
func (t *tlsCert) set(data []byte) error {
	c, err := tls.X509KeyPair(data, data)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.cur, t.pem = &c, data
	t.mu.Unlock()
	return nil
}

// reset drops the current certificate and its cache, and fetches the one
// now chosen: the choice changed.
func (t *tlsCert) reset() {
	t.mu.Lock()
	t.cur, t.pem = nil, nil
	t.mu.Unlock()
	if err := os.Remove(t.cache); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("web certificate: removing the cache", "err", err)
	}
	select {
	case t.kick <- struct{}{}:
	default:
	}
}

func (t *tlsCert) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// portitor-manager and the HA peer pin tls_cert, asked for by name, so a
	// certificate chosen under Settings never breaks them.
	if t.cur != nil && (hello == nil || hello.ServerName != PinnedServerName) {
		return t.cur, nil
	}
	return t.fallback, nil
}

// run fetches the certificate now, then every tlsCertRefresh (every
// tlsCertRetry while a chosen one is missing) and when the choice changes.
func (t *tlsCert) run(ctx context.Context) {
	for {
		chosen, err := t.fetch(ctx)
		if err != nil {
			slog.Warn("web certificate: fetching from the agent", "err", err)
		}
		t.mu.Lock()
		wait := tlsCertRefresh
		if chosen && t.cur == nil {
			wait = tlsCertRetry
		}
		t.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-t.kick:
		case <-time.After(wait):
		}
	}
}

// fetch gets the chosen certificate from the agent; chosen says whether
// one is chosen.
func (t *tlsCert) fetch(ctx context.Context) (chosen bool, err error) {
	st, err := t.s.settings()
	if err != nil {
		return false, err
	}
	if st.WebCertificateID == nil {
		return false, nil
	}
	cert, err := t.s.certificateByID(ctx, *st.WebCertificateID)
	if err != nil {
		return true, err
	}
	if cert == nil {
		return true, errors.New("the chosen certificate is not there")
	}
	inst, err := t.s.instanceByID(ctx, cert.InstanceID)
	if err != nil {
		return true, err
	}
	if inst == nil {
		return true, errors.New("the chosen certificate's virtual firewall is not there")
	}
	f, err := t.fromAgents(ctx, inst.Name, cert.Name)
	if err != nil {
		return true, fmt.Errorf("%s/%s: %w", inst.Name, cert.Name, err)
	}
	data := []byte(f.FullChain + f.PrivKey)
	t.mu.Lock()
	same := bytes.Equal(data, t.pem)
	t.mu.Unlock()
	if same {
		return true, nil
	}
	if err := t.set(data); err != nil {
		return true, fmt.Errorf("agent's certificate %s/%s: %w", inst.Name, cert.Name, err)
	}
	slog.Info("web certificate: loaded", "certificate", inst.Name+"/"+cert.Name)
	tmp := t.cache + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return true, err
	}
	return true, os.Rename(tmp, t.cache)
}

// fromAgents asks this host's agent for the certificate first: on a
// cluster's standby it holds a copy of the active host's (the agents copy
// them), so the standby serves the same certificate and keeps getting it
// when the primary is gone. Then the agent of the firewall the virtual
// firewall is on, if that is another.
func (t *tlsCert) fromAgents(ctx context.Context, instance, name string) (*agentapi.CertificateFiles, error) {
	var agents []agentAPI
	var ids []uint
	if fw, err := t.s.localFirewall(ctx); err == nil {
		if a, _, err := t.s.firewallAgent(fw.ID); err == nil {
			agents, ids = append(agents, a), append(ids, fw.ID)
		}
	}
	if a, fw, err := t.s.instanceAgent(instance); err == nil && (fw == nil || !slices.Contains(ids, fw.ID)) {
		agents = append(agents, a)
	} else if err != nil && len(agents) == 0 {
		return nil, err
	}
	var errs []error
	for _, a := range agents {
		ca, ok := a.(certAgent)
		if !ok {
			errs = append(errs, errors.New("agent client cannot fetch certificates"))
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		f, err := ca.Certificate(cctx, instance, name)
		cancel()
		if err == nil {
			return f, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// kickIfChanged fetches again when the chosen certificate is no longer
// before's: a replica's copy or a restore changed the settings, which
// reset() alone would not see.
func (t *tlsCert) kickIfChanged(before *uint) {
	st, err := t.s.settings()
	if err != nil || equalPtr(before, st.WebCertificateID) {
		return
	}
	t.reset()
}

// CertFingerprint is the SHA-256 of the first certificate in the PEM file
// path, hex: what portitor-manager and the HA peer pin.
func CertFingerprint(path string) (string, error) {
	if path == "" {
		return "", errors.New("no tls_cert: portitor-config serves plain HTTP, which portitor-manager reaches on this host only")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("%s: no PEM certificate", path)
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}
