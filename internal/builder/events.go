// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package builder

import "github.com/abundo/portitor/internal/fwconfig"

// eventOverrides are the tree's notifications event entries that change a
// kind's severity or alarm mode, in the tree's order.
func (d *data) eventOverrides() []fwconfig.EventOverride {
	if d.tree == nil {
		return nil
	}
	var out []fwconfig.EventOverride
	for _, e := range d.tree.Root.ListAt("notifications/event") {
		o := fwconfig.EventOverride{Kind: e.Leaf("kind"), Severity: e.Leaf("severity"), Mode: e.Leaf("alarm")}
		if o.Severity != "" || o.Mode != "" {
			out = append(out, o)
		}
	}
	return out
}
