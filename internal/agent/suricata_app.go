// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"os"
	"strings"

	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

// Application matching (fwconfig/app.go, render/app.go): an instance with
// a rule with applications runs its own Suricata on the ruleset's NFQUEUE
// (render.Units.SuricataApp, portitor-suricata-app@.service), apart from
// the IDS's, which reads NFLOG.

// applySuricataApp starts, restarts or stops an instance's application
// matching. Its suricata.yaml or rules changed restart it: the
// applications in use are its parsers too. Connections pending meanwhile
// are accepted unidentified (fail-open) or dropped (fail-closed).
func (a *Agent) applySuricataApp(ctx context.Context, in *fwconfig.Instance, files render.InstanceFiles, changed map[string]bool) error {
	unit := a.cfg.Units.SuricataApp(in)
	if !in.HasApps() {
		a.disable(ctx, unit)
		if !a.cfg.DryRun {
			_ = os.Remove(files.SuricataApp)
			_ = os.Remove(files.SuricataAppRules())
		}
		return nil
	}
	active, _ := a.run.Run(ctx, "", "systemctl", "is-active", unit)
	if strings.TrimSpace(string(active)) != "active" {
		return a.do(ctx, command{Name: "systemctl", Args: []string{"enable", "--now", unit}})
	}
	if changed[files.SuricataApp] || changed[files.SuricataAppRules()] {
		return a.do(ctx, command{Name: "systemctl", Args: []string{"restart", unit}})
	}
	return nil
}
