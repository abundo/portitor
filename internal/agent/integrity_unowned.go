// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/abundo/portitor/internal/agentapi"
)

// The unowned files (dev/design-integrity.md, phase 4): the places where a
// file that no package, Portitor or an update put there is how a change
// persists (a service, a cron job, a login key, a preloaded library). Their
// regular files that aren't packaged, rendered or Portitor's are compared
// with a baseline taken like Portitor's files: at the first check and at an
// update's end. A new or changed one is a finding; one removed is dropped
// from the baseline (nothing to report). Symlinks are left out: systemd's
// enable and mask links come and go with the agent's units.

// classUnowned is the class of a file in unownedPlaces that no package,
// Portitor or an update installed.
const classUnowned = "unowned"

// unownedPlaces are the directories (all their files) and files watched.
var unownedPlaces = []string{
	"/usr/local",
	"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
	"/var/spool/cron/crontabs",
	"/etc/systemd/system",
	"/etc/sudoers.d",
	"/etc/profile.d",
	"/root/.ssh",
	"/etc/ld.so.preload",
}

// unownedGlobs are watched places by pattern (each user's SSH keys).
var unownedGlobs = []string{"/home/*/.ssh"}

// underUnowned says whether a path is in one of the places.
func (in *integrity) underUnowned(path string) bool {
	for _, p := range in.unownedPlaces {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	for _, g := range in.unownedGlobs {
		if ok, _ := filepath.Match(g, path); ok {
			return true
		}
		if ok, _ := filepath.Match(g+"/*", path); ok {
			return true
		}
	}
	return false
}

// scanUnowned reads the places: the checksums of their regular files that
// aren't packaged, rendered or Portitor's.
func (in *integrity) scanUnowned() map[string]string {
	in.mu.Lock()
	skip := map[string]bool{}
	for p := range in.expected {
		skip[p] = true
	}
	packaged, globs := in.packaged, in.portitorGlobs
	places := append([]string{}, in.unownedPlaces...)
	globsU := in.unownedGlobs
	in.mu.Unlock()
	for _, g := range globsU {
		m, _ := filepath.Glob(g)
		places = append(places, m...)
	}
	out := map[string]string{}
	for _, root := range places {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			if _, ok := packaged[p]; ok || skip[p] {
				return nil
			}
			for _, g := range globs {
				if ok, _ := filepath.Match(g, p); ok {
					return nil
				}
			}
			if data, err := os.ReadFile(p); err == nil {
				out[p] = sum(data)
			}
			return nil
		})
	}
	return out
}

// planUnowned compares the unowned files with the baseline. Pure.
func planUnowned(base, now map[string]string) map[string]agentapi.IntegrityFinding {
	out := map[string]agentapi.IntegrityFinding{}
	for p, got := range now {
		switch want, ok := base[p]; {
		case !ok:
			out[p] = agentapi.IntegrityFinding{Path: p, Class: classUnowned, Kind: "added",
				Detail: "a file no package, Portitor or update installed; sha256 " + got}
		case want != got:
			out[p] = agentapi.IntegrityFinding{Path: p, Class: classUnowned, Kind: "modified",
				Detail: fmt.Sprintf("expected sha256 %s, found %s", want, got)}
		}
	}
	return out
}

// takeUnowned drops the removed files from the baseline and returns the
// findings. The caller holds in.mu.
func (in *integrity) takeUnowned(now map[string]string) map[string]agentapi.IntegrityFinding {
	for p := range in.base.Unowned {
		if _, ok := now[p]; !ok {
			delete(in.base.Unowned, p)
		}
	}
	in.unowned = now
	return planUnowned(in.base.Unowned, now)
}
