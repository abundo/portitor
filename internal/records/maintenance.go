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

// maintenanceFile holds the latest maintenance run. It is small and read
// seldom (a run's step, the Updates page), so it is read each time.
const maintenanceFile = "maintenance.json"

func (g *Files) MaintenanceRun() (*models.MaintenanceRun, error) {
	defer g.files.begin()()
	b := g.files.maint
	if g.files.dir != "" {
		var err error
		b, err = os.ReadFile(g.files.path(maintenanceFile))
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
	var r models.MaintenanceRun
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (g *Files) SetMaintenanceRun(run *models.MaintenanceRun) error {
	end, err := g.files.beginWrite()
	if err != nil {
		return err
	}
	defer end()
	b, err := json.Marshal(run)
	if err != nil {
		return err
	}
	if g.files.dir == "" {
		g.files.maint = b
		return nil
	}
	return datastore.WriteFile(g.files.path(maintenanceFile), b)
}
