// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// EAP-TTLS's keys (internal/radius) are TLS 1.2's exported keying
// material, also with a client that has no extended master secret.
//
//go:debug tlsunsafeekm=1

// portitor-agent runs on the firewall. It applies configuration pushed by
// portitor-config and reports status. See AGENTS.md for the architecture.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/abundo/portitor/internal/agent"
	"github.com/abundo/portitor/internal/buildinfo"
	"github.com/abundo/portitor/internal/dhcpd"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

func main() {
	if filepath.Base(os.Args[0]) == "portitor" {
		if err := cliCommand().Execute(); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	}
	var configFile string
	root := &cobra.Command{
		Use:           "portitor-agent",
		Short:         "Portitor agent: applies configuration from portitor-config",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       buildinfo.Version,
	}
	root.PersistentFlags().StringVarP(&configFile, "config", "f", agent.DefaultConfigFile, "config file")

	root.AddCommand(&cobra.Command{
		Use:   "start",
		Short: "Run the agent",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := agent.LoadConfig(configFile)
			if err != nil {
				return err
			}
			setupLog(cfg.LogLevel)
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			a := agent.New(cfg)
			defer a.Stop()
			if err := a.Start(ctx); err != nil {
				// Keep serving: the GUI is how the operator fixes it.
				slog.Error("restoring configuration failed", "err", err)
			}
			return a.Serve(ctx)
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "early",
		Short: "Load the boot-time policy that closes the host until the agent applies (portitor-early.service)",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := agent.LoadConfig(configFile)
			if err != nil {
				// Closed all the same, without the anti-lockout rule.
				slog.Error("boot-time policy without anti-lockout", "err", err)
				cfg = nil
			}
			return agent.LoadEarly(cmd.Context(), cfg, &agent.ExecRunner{Log: &agent.OpLog{}})
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "nic-name MAC [NAME]",
		Short: "Name the physical NIC with the MAC address at the next boot (portitor-setup; without NAME it keeps its kernel name)",
		Long: "Writes the NIC's systemd .link file and updates the initramfs: udev names the NIC at the next boot.\n" +
			"For a firewall in use, rename a NIC with the firewall's rename-nic action instead: it renames the\n" +
			"interface in the configuration and commits once the host has rebooted.",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := agent.LoadPaths(configFile)
			if err != nil {
				return err
			}
			name := ""
			if len(args) == 2 {
				name = args[1]
			}
			names, err := agent.SetNICNameOffline(cmd.Context(), cfg, args[0], name)
			if err != nil {
				return err
			}
			for _, n := range names {
				fmt.Printf("%s %s\n", n.MAC, n.Name)
			}
			return nil
		},
	})

	var hosts []string
	var tokenFile, certFile, keyFile string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Create the API token and TLS certificate, and print what portitor-config needs",
		RunE: func(cmd *cobra.Command, args []string) error {
			token, fp, err := agent.InitFiles(tokenFile, certFile, keyFile, hosts)
			if err != nil {
				return err
			}
			fmt.Printf("token:       %s\nfingerprint: %s\n", token, fp)
			fmt.Println("\nEnter both under Admin > Firewalls in portitor-config.")
			return nil
		},
	}
	initCmd.Flags().StringSliceVar(&hosts, "host", nil, "names/addresses for the certificate (repeatable)")
	initCmd.Flags().StringVar(&tokenFile, "token-file", "/etc/portitor/agent.token", "")
	initCmd.Flags().StringVar(&certFile, "tls-cert", "/etc/portitor/agent.crt", "")
	initCmd.Flags().StringVar(&keyFile, "tls-key", "/etc/portitor/agent.key", "")
	root.AddCommand(initCmd)

	var sample bool
	renderCmd := &cobra.Command{
		Use:   "render [document.json]",
		Short: "Render a document to stdout without applying it",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var doc fwconfig.Document
			switch {
			case sample:
				doc = fwconfig.SampleDocument()
			case len(args) == 1:
				data, err := os.ReadFile(args[0])
				if err != nil {
					return err
				}
				if err := json.Unmarshal(data, &doc); err != nil {
					return err
				}
			default:
				return fmt.Errorf("give a document file or --sample")
			}
			b, err := render.Render(doc, render.Options{Paths: render.DefaultPaths(), Units: render.DefaultUnits()})
			if err != nil {
				return err
			}
			for _, f := range b.Redacted() {
				fmt.Printf("===== %s =====\n%s\n", f.Path, f.Content)
			}
			return nil
		},
	}
	renderCmd.Flags().BoolVar(&sample, "sample", false, "render the built-in sample document")
	root.AddCommand(renderCmd)

	var stateDir string
	nsExec := &cobra.Command{
		Use:                "netns-exec [--keep-sys-admin] <instance> -- <command> [args...]",
		Short:              "Exec a command in an instance's network namespace (used by systemd units)",
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 && strings.HasPrefix(args[0], "--state-dir=") {
				stateDir = strings.TrimPrefix(args[0], "--state-dir=")
				args = args[1:]
			}
			keepSysAdmin := len(args) > 0 && args[0] == "--keep-sys-admin"
			if keepSysAdmin {
				args = args[1:]
			}
			if len(args) < 3 || args[1] != "--" {
				return fmt.Errorf("usage: portitor-agent netns-exec [--state-dir=DIR] [--keep-sys-admin] <instance> -- <command> [args...]")
			}
			return agent.NetnsExec(stateDir, args[0], args[2:], keepSysAdmin)
		},
	}
	stateDir = render.DefaultPaths().StateDir
	root.AddCommand(nsExec)

	root.AddCommand(&cobra.Command{
		Use:   "hup <pid>",
		Short: "Reload a unit's daemon by SIGHUP, unless it is still starting (used by systemd units)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pid, err := strconv.Atoi(args[0])
			if err != nil {
				return err
			}
			return agent.Hup(pid)
		},
	})

	var dopt dhcpd.Options
	dhcpdCmd := &cobra.Command{
		Use:   "dhcpd <instance>",
		Short: "Run an instance's DHCP server (used by portitor-dhcpd@.service)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !fwconfig.ValidInstanceName(args[0]) {
				return fmt.Errorf("invalid instance %q", args[0])
			}
			p := render.DefaultPaths()
			files := p.Files(&fwconfig.Instance{Name: args[0]})
			if dopt.Config == "" {
				dopt.Config = files.DHCPD
			}
			if dopt.LeaseDir == "" {
				dopt.LeaseDir = files.DHCPDState
			}
			if dopt.Socket == "" {
				dopt.Socket = files.DHCPDSocket()
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return dhcpd.Run(ctx, dopt)
		},
	}
	dhcpdCmd.Flags().StringVar(&dopt.Config, "config", "", "the config (default <etc>/dhcpd/<instance>/dhcpd.json)")
	dhcpdCmd.Flags().StringVar(&dopt.LeaseDir, "leases", "", "the lease log's directory (default <state>/dhcpd/<instance>)")
	dhcpdCmd.Flags().StringVar(&dopt.Socket, "socket", "", "the control socket (default <run>/dhcpd/<instance>/control.sock)")
	root.AddCommand(dhcpdCmd)

	root.AddCommand(&cobra.Command{
		Use:    "netlogon-verify",
		Short:  "Check one MS-CHAPv2 response at a domain controller (run by the agent; JSON on stdin)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return agent.NetlogonVerifyMain(cmd.Context(), os.Stdin, os.Stdout)
		},
	})

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func setupLog(level string) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	slog.SetDefault(slog.New(agent.Logs.Handler(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))))
}
