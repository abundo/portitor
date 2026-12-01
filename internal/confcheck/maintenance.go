// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"github.com/abundo/portitor/internal/cron"
	"github.com/abundo/portitor/internal/datastore"
)

// checkMaintenance: the maintenance runs' schedule is a cron schedule.
func checkMaintenance(t *datastore.Tree) []error {
	st := t.Root.Containers["settings"]
	if st == nil {
		return nil
	}
	spec := st.Leaf("maintenance-schedule")
	if spec == "" {
		return nil
	}
	if _, err := cron.Parse(spec); err != nil {
		return []error{&datastore.Error{Path: "/settings/maintenance-schedule", Msg: err.Error()}}
	}
	return nil
}
