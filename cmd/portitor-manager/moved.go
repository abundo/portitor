// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// viaEnv is set by portitor when it runs portitor-config for one of its
// commands.
const viaEnv = "PORTITOR_VIA"

// movedCommands are portitor-config's commands for people, which are
// portitor's since 1.1.0 (portitor runs them here). The rest are for the
// units, the installer and portitor-manager.
var movedCommands = []string{
	"cli", "set", "api", "commit", "confirm", "rollback", "createadmin",
	"reset-2fa", "promote", "witness-string", "secondary-info", "add-secondary",
	"fingerprint", "agent-url", "mib",
}

// markMoved marks root's moved commands.
func markMoved(root *cobra.Command) {
	moved := map[string]bool{}
	for _, n := range movedCommands {
		moved[n] = true
	}
	for _, c := range root.Commands() {
		if moved[c.Name()] {
			if c.Annotations == nil {
				c.Annotations = map[string]string{}
			}
			c.Annotations["moved"] = "portitor " + c.Name()
		}
	}
}

// refuseMoved refuses a moved command a person at a terminal ran as
// portitor-config, naming the portitor command to use; scripts and
// portitor-manager's SSH calls, with no terminal, still run them.
func refuseMoved(cmd *cobra.Command) error {
	to := cmd.Annotations["moved"]
	if to == "" || os.Getenv(viaEnv) != "" || os.Getenv(droppedEnv) != "" || !term.IsTerminal(int(os.Stderr.Fd())) {
		return nil
	}
	return fmt.Errorf("portitor-config %s is %q since 1.1.0 (sudo %s); portitor-config is for the services and the installer", cmd.Name(), to, to)
}
