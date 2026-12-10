// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

// The host's physical NICs' names (dev/design-nic-names.md): kept by MAC
// address in <state_dir>/nic-names.json and rendered as systemd .link
// files (render.NICLinkFile), which udev applies at the next boot. The
// agent never renames a NIC itself: the configuration names the NIC by
// its new name once the host has rebooted and portitor-config commits.

const nicNamesFile = "nic-names.json"

func nicNamesPath(stateDir string) string { return filepath.Join(stateDir, nicNamesFile) }

// LoadNICNames reads the names; none when there is no file.
func LoadNICNames(stateDir string) ([]fwconfig.NICName, error) {
	b, err := os.ReadFile(nicNamesPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []fwconfig.NICName
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", nicNamesFile, err)
	}
	return out, nil
}

// nicNames is the names for rendering. A file it can't read is logged and
// renders none, which doesn't fail an apply; writeBundle then leaves the
// .link files alone rather than remove them.
func (a *Agent) nicNames() []fwconfig.NICName {
	n, err := LoadNICNames(a.cfg.Paths.StateDir)
	if err != nil {
		slog.Error("nic names", "err", err)
	}
	return n
}

// SetNICName gives the NIC with the MAC address name, or takes its name
// away (name ""), in names: pure, the rules checked.
func SetNICName(names []fwconfig.NICName, mac, name string) ([]fwconfig.NICName, error) {
	mac, err := fwconfig.NormalizeMAC(mac)
	if err != nil {
		return nil, err
	}
	if name != "" {
		if msg := fwconfig.CheckNICName(name); msg != "" {
			return nil, fmt.Errorf("name %s: %s", name, msg)
		}
	}
	out := []fwconfig.NICName{}
	for _, n := range names {
		switch {
		case n.MAC == mac:
			continue
		case name != "" && n.Name == name:
			return nil, fmt.Errorf("name %s is the NIC %s's already", name, n.MAC)
		}
		out = append(out, n)
	}
	if name != "" {
		out = append(out, fwconfig.NICName{MAC: mac, Name: name})
	}
	slices.SortFunc(out, func(a, b fwconfig.NICName) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// RenameNIC sets a NIC's name for the next boot: nic-names.json, the .link
// files, and the initramfs (which has its own copy of them). Serialized
// with the applies, which render the same files.
func (a *Agent) RenameNIC(ctx context.Context, mac, name string) ([]fwconfig.NICName, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	old, err := LoadNICNames(a.cfg.Paths.StateDir)
	if err != nil {
		return nil, err
	}
	names, err := SetNICName(old, mac, name)
	if err != nil {
		return nil, err
	}
	if err := a.writeNICNames(ctx, names); err != nil {
		return nil, err
	}
	slog.Info("nic name set for the next boot", "mac", mac, "name", name)
	return names, nil
}

// writeNICNames writes nic-names.json and the .link files, removes the
// .link files of ours it no longer has, and updates the initramfs when a
// file changed.
func (a *Agent) writeNICNames(ctx context.Context, names []fwconfig.NICName) error {
	b, err := json.MarshalIndent(names, "", "  ")
	if err != nil {
		return err
	}
	// The agent's own state: written in a dry run too.
	if err := atomicWrite(nicNamesPath(a.cfg.Paths.StateDir), append(b, '\n'), 0o644); err != nil {
		return err
	}
	keep := map[string]bool{}
	changed := false
	for _, n := range names {
		f := render.File{Path: render.NICLinkPath(a.cfg.Paths.LinkDir, n.Name), Content: render.NICLinkFile(n), Mode: 0o644}
		keep[f.Path] = true
		c, err := a.writeFile(f)
		if err != nil {
			return err
		}
		changed = changed || c
	}
	if len(a.removeStaleLinks(keep)) > 0 {
		changed = true
	}
	if changed {
		return a.updateInitramfs(ctx)
	}
	return nil
}

// removeStaleLinks removes our .link files not in keep, and returns them.
func (a *Agent) removeStaleLinks(keep map[string]bool) []string {
	if a.cfg.Paths.LinkDir == "" {
		return nil
	}
	matches, _ := filepath.Glob(filepath.Join(a.cfg.Paths.LinkDir, render.NICLinkPrefix+"*.link"))
	var removed []string
	for _, m := range matches {
		if keep[m] {
			continue
		}
		if c, err := os.ReadFile(m); err != nil || !render.Generated(c) {
			continue
		}
		if a.cfg.DryRun {
			a.log.Infof("dry-run: would remove %s", m)
			continue
		}
		if err := os.Remove(m); err == nil {
			removed = append(removed, m)
		}
	}
	return removed
}

// linkChanged reports whether an apply changed a .link file.
func (a *Agent) linkChanged(changed map[string]bool) bool {
	for p := range changed {
		if a.cfg.Paths.LinkDir != "" && filepath.Dir(p) == filepath.Clean(a.cfg.Paths.LinkDir) {
			return true
		}
	}
	return false
}

// updateInitramfs has the initramfs take the .link files: a NIC it brings
// up would keep its kernel name otherwise. Where there is no
// update-initramfs (a container), there is no initramfs to update.
func (a *Agent) updateInitramfs(ctx context.Context) error {
	if _, err := exec.LookPath("update-initramfs"); err != nil && !a.cfg.DryRun {
		slog.Info("no update-initramfs: the .link files are read from the root filesystem only")
		return nil
	}
	if err := a.do(ctx, command{Name: "update-initramfs", Args: []string{"-u"}}); err != nil {
		return fmt.Errorf("update-initramfs: %w", err)
	}
	return nil
}

func nonNilNames(n []fwconfig.NICName) []fwconfig.NICName {
	if n == nil {
		return []fwconfig.NICName{}
	}
	return n
}

// SetNICNameOffline is `portitor-agent nic-name`: portitor-setup's, at
// install, without the agent running. It writes what RenameNIC writes; the
// agent's next apply renders the same files and records them for the
// integrity check.
func SetNICNameOffline(ctx context.Context, cfg *Config, mac, name string) ([]fwconfig.NICName, error) {
	old, err := LoadNICNames(cfg.Paths.StateDir)
	if err != nil {
		return nil, err
	}
	names, err := SetNICName(old, mac, name)
	if err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(names, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := atomicWrite(nicNamesPath(cfg.Paths.StateDir), append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	keep := map[string]bool{}
	for _, n := range names {
		p := render.NICLinkPath(cfg.Paths.LinkDir, n.Name)
		keep[p] = true
		if err := atomicWrite(p, []byte(render.NICLinkFile(n)), 0o644); err != nil {
			return nil, err
		}
	}
	matches, _ := filepath.Glob(filepath.Join(cfg.Paths.LinkDir, render.NICLinkPrefix+"*.link"))
	for _, m := range matches {
		if c, err := os.ReadFile(m); err == nil && !keep[m] && render.Generated(c) {
			os.Remove(m)
		}
	}
	if _, err := exec.LookPath("update-initramfs"); err == nil {
		if out, err := exec.CommandContext(ctx, "update-initramfs", "-u").CombinedOutput(); err != nil {
			return nil, fmt.Errorf("update-initramfs: %v: %s", err, out)
		}
	}
	return names, nil
}
