// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package records

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/models"
)

// nicRenameFile holds the pending NIC rename (dev/design-nic-names.md). It
// is read at every edit of the candidate (the freeze), so it is small;
// read each time, as a console command beside the daemon may write it.
const nicRenameFile = "nic-rename.json"

func (g *Files) NICRename() (*models.NICRename, error) {
	defer g.files.begin()()
	b := g.files.nicRename
	if g.files.dir != "" {
		var err error
		b, err = os.ReadFile(g.files.path(nicRenameFile))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	if b == nil {
		return nil, nil
	}
	var r models.NICRename
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// SetNICRename replaces the pending rename; nil removes it, which lifts
// the freeze.
func (g *Files) SetNICRename(r *models.NICRename) error {
	end, err := g.files.beginWrite()
	if err != nil {
		return err
	}
	defer end()
	if r == nil {
		if g.files.dir == "" {
			g.files.nicRename = nil
			return nil
		}
		err := os.Remove(g.files.path(nicRenameFile))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if g.files.dir == "" {
		g.files.nicRename = b
		return nil
	}
	return datastore.WriteFile(g.files.path(nicRenameFile), b)
}
