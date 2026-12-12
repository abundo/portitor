// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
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
// files (render.NICLinkFile), which udev applies at boot. A rename is
// recorded first (AllowNICName: the names the configuration may give the
// NIC); the commit that renames the interface in the configuration makes
// the document's name the NIC's (FollowNICNames), and the apply renames
// the NIC to it (planNICRenames) before anything else, as a rollback
// renames it back.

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

// AllowNICName records that the configuration may name the NIC with the
// MAC address name (a rename to come) or from (its name now, for a
// rollback), in names: pure. Nothing changes on the host until an apply
// names it so.
func AllowNICName(names []fwconfig.NICName, mac, from, name string) ([]fwconfig.NICName, error) {
	mac, err := fwconfig.NormalizeMAC(mac)
	if err != nil {
		return nil, err
	}
	if msg := fwconfig.CheckNICName(name); msg != "" {
		return nil, fmt.Errorf("name %s: %s", name, msg)
	}
	if from != "" && !fwconfig.ValidIfaceName(from) {
		return nil, fmt.Errorf("name %q is not an interface name", from)
	}
	out := []fwconfig.NICName{}
	found := false
	for _, n := range names {
		if n.MAC != mac {
			if n.Has(name) {
				return nil, fmt.Errorf("name %s is the NIC %s's already", name, n.MAC)
			}
			out = append(out, n)
			continue
		}
		found = true
		n.Names = slices.Clone(n.Names)
		for _, add := range []string{from, name} {
			if add != "" && !n.Has(add) {
				n.Names = append(n.Names, add)
			}
		}
		out = append(out, n)
	}
	if !found {
		n := fwconfig.NICName{MAC: mac}
		for _, add := range []string{from, name} {
			if add != "" && !n.Has(add) {
				n.Names = append(n.Names, add)
			}
		}
		out = append(out, n)
	}
	sortNICNames(out)
	return out, nil
}

func sortNICNames(out []fwconfig.NICName) {
	slices.SortFunc(out, func(a, b fwconfig.NICName) int { return strings.Compare(a.MAC, b.MAC) })
}

// FollowNICNames makes each NIC's Name the one of its names the document
// gives a physical interface: pure. A NIC the document names by none of
// them keeps its Name.
func FollowNICNames(names []fwconfig.NICName, doc *fwconfig.Document) []fwconfig.NICName {
	used := map[string]bool{}
	for _, in := range doc.Instances {
		for _, ifc := range in.Interfaces {
			if ifc.Kind == fwconfig.KindPhysical || ifc.Kind == "" {
				used[ifc.Name] = true
			}
		}
	}
	out := make([]fwconfig.NICName, 0, len(names))
	for _, n := range names {
		if !used[n.Name] {
			for _, alt := range n.Names {
				if used[alt] {
					if n.Name != "" && !slices.Contains(n.Names, n.Name) {
						n.Names = append(slices.Clone(n.Names), n.Name)
					}
					n.Name = alt
					break
				}
			}
		}
		out = append(out, n)
	}
	return out
}

// planNICRenames are the commands that give the NICs in namespace ns
// (links, from ip -j) their names: link down, rename, and up again if it
// was. A NIC is known by its permanent MAC address (a cluster sets a
// shared one), else its address. A name another device has is left alone.
func planNICRenames(ns string, links map[string]ipLink, names []fwconfig.NICName) []command {
	byMAC := map[string]string{}
	for _, n := range names {
		if n.Name != "" {
			byMAC[n.MAC] = n.Name
		}
	}
	devs := slices.Sorted(maps.Keys(links))
	var cmds []command
	for _, dev := range devs {
		l := links[dev]
		mac := strings.ToLower(l.PermAddr)
		if mac == "" {
			mac = strings.ToLower(l.Address)
		}
		want, ok := byMAC[mac]
		if !ok || want == dev {
			continue
		}
		if _, taken := links[want]; taken {
			continue
		}
		cmds = append(cmds, ipCmd(ns, "link", "set", "dev", dev, "down"),
			ipCmd(ns, "link", "set", "dev", dev, "name", want))
		if l.up() {
			cmds = append(cmds, ipCmd(ns, "link", "set", "dev", want, "up"))
		}
	}
	return cmds
}

// renameNICs gives the host's NICs the names the document uses, in the
// root namespace and the instances' (a NIC moved into one stays there).
func (a *Agent) renameNICs(ctx context.Context, names []fwconfig.NICName) error {
	nss, err := a.listNamespaces(ctx)
	if err != nil {
		return err
	}
	for _, ns := range append([]string{""}, nss...) {
		if ns != "" && !strings.HasPrefix(ns, "fw-") {
			continue
		}
		links, err := a.links(ctx, ns)
		if err != nil {
			return err
		}
		for _, c := range planNICRenames(ns, links, names) {
			if err := a.do(ctx, c); err != nil {
				return fmt.Errorf("renaming a NIC: %w", err)
			}
		}
	}
	return nil
}

// RenameNIC records a NIC's coming name (AllowNICName). Serialized with
// the applies, which read and write the same file.
func (a *Agent) RenameNIC(mac, from, name string) ([]fwconfig.NICName, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	old, err := LoadNICNames(a.cfg.Paths.StateDir)
	if err != nil {
		return nil, err
	}
	names, err := AllowNICName(old, mac, from, name)
	if err != nil {
		return nil, err
	}
	if err := saveNICNames(a.cfg.Paths.StateDir, names); err != nil {
		return nil, err
	}
	slog.Info("nic name allowed", "mac", mac, "from", from, "name", name)
	return names, nil
}

// saveNICNames writes nic-names.json: the agent's own state, written in a
// dry run too.
func saveNICNames(stateDir string, names []fwconfig.NICName) error {
	b, err := json.MarshalIndent(nonNilNames(names), "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(nicNamesPath(stateDir), append(b, '\n'), 0o644)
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
	if err := saveNICNames(cfg.Paths.StateDir, names); err != nil {
		return nil, err
	}
	keep := map[string]bool{}
	for _, n := range names {
		if n.Name == "" {
			continue
		}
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
