// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/abundo/portitor/internal/agent"
)

// configCommands are portitor's commands that portitor-config runs: the
// configuration and the firewall's users and cluster. portitor-config,
// run as root, drops to its data directory's owner itself.
var configCommands = []struct{ use, short string }{
	{"cli", "The configuration CLI; it reads commands from stdin when that is not a terminal"},
	{"set", "Change leaves of a configuration entry (set RESOURCE NAME KEY=VALUE...)"},
	{"api", "Send one API request as the console admin (api METHOD PATH [JSON|-])"},
	{"commit", "Commit the configuration; confirm it within --confirm seconds or it rolls back"},
	{"confirm", "Confirm the commit waiting for confirmation"},
	{"rollback", "Roll back the commit waiting for confirmation"},
	{"createadmin", "Create a GUI user, or reset an existing user's password"},
	{"reset-2fa", "Turn off a GUI user's two-factor login"},
	{"promote", "Make this cluster secondary the primary, its primary lost, and commit"},
	{"witness-string", "Print the firewall cluster's witness string, for portitor-manager add-witness"},
	{"secondary-info", "On a new host: print what a cluster primary needs to add it as its secondary"},
	{"add-secondary", "On a cluster primary: add the host of secondary-info's JSON (stdin) as its secondary"},
	{"fingerprint", "Print the GUI certificate's SHA-256 fingerprint"},
	{"agent-url", "Print the URL the GUI reaches this firewall's agent at"},
	{"mib", "Print PORTITOR-MIB, the state's MIB for SNMP"},
}

// addConfigCommands adds configCommands to root, each running
// "portitor-config <command> <args>" in its place. Its own flags and help
// are portitor-config's.
func addConfigCommands(root *cobra.Command) {
	for _, c := range configCommands {
		root.AddCommand(&cobra.Command{
			Use:                c.use,
			Short:              c.short,
			GroupID:            "config",
			DisableFlagParsing: true,
			RunE: func(cmd *cobra.Command, args []string) error {
				return execConfig(append([]string{c.use}, args...))
			},
		})
	}
}

// addSetupCommand adds "setup", which runs the ISO's portitor-setup in its
// place: the LAN and WAN again, --join and --show-join. A host installed
// without the ISO has no portitor-setup, and no setup command.
func addSetupCommand(root *cobra.Command) {
	path, err := exec.LookPath("portitor-setup")
	if err != nil {
		return
	}
	root.AddCommand(&cobra.Command{
		Use:                "setup",
		Short:              "The installation's setup: LAN and WAN again, --join adds a firewall or cluster secondary, --show-join prints this host's string",
		GroupID:            "config",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			err := syscall.Exec(path, append([]string{"portitor-setup"}, args...), os.Environ())
			return fmt.Errorf("run %s: %w", path, err)
		},
	})
}

// addInstallCommand adds "install", which runs the installer's copy that
// install.py keeps on the host (agent.InstallerPath), with its own options:
// "portitor install --install v1.2.0 --manager". Only where that copy is.
func addInstallCommand(root *cobra.Command) {
	if !fileExists(agent.InstallerPath) {
		return
	}
	root.AddCommand(&cobra.Command{
		Use:                "install [install.py options]",
		Short:              "Update or install Portitor with install.py (--help for its options)",
		GroupID:            "config",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			py, err := exec.LookPath("python3")
			if err != nil {
				return errors.New("python3 is not installed")
			}
			err = syscall.Exec(py, append([]string{"python3", agent.InstallerPath}, args...), os.Environ())
			return fmt.Errorf("run %s: %w", agent.InstallerPath, err)
		},
	})
}

// execConfig replaces this process by portitor-config with args.
func execConfig(args []string) error {
	path := ""
	if exe, err := os.Executable(); err == nil {
		if p := filepath.Join(filepath.Dir(exe), "portitor-config"); fileExists(p) {
			path = p
		}
	}
	if path == "" {
		p, err := exec.LookPath("portitor-config")
		if err != nil {
			return errors.New("portitor-config is not installed on this host: the configuration is in portitor-manager's GUI")
		}
		path = p
	}
	env := append(os.Environ(), "PORTITOR_VIA=1")
	err := syscall.Exec(path, append([]string{"portitor-config"}, args...), env)
	return fmt.Errorf("run %s: %w", path, err)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
