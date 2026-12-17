// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/abundo/portitor/internal/buildinfo"
	"github.com/abundo/portitor/web"
)

// portalCommand is portitor-manager's: the manager of the firewalls' own
// portitor-configs, and the witness of firewall clusters (manager.yaml).
func portalCommand() *cobra.Command {
	var configFile, bind string
	var debug bool
	root := &cobra.Command{
		Use:              "portitor-manager",
		Short:            "Portitor: the manager of the firewalls, and the firewall clusters' witness",
		SilenceUsage:     true,
		SilenceErrors:    true,
		Version:          buildinfo.Version,
		PersistentPreRun: setLogging(&debug),
	}
	root.PersistentFlags().StringVarP(&configFile, "config", "f", web.DefaultConfigFile, "config file")
	root.PersistentFlags().BoolVarP(&debug, "debug", "d", false, "debug logging")

	load := func() (*web.PortalConfig, error) {
		cfg, err := web.LoadPortalConfig(configFile)
		if err != nil {
			return nil, err
		}
		if bind != "" {
			cfg.Bind = bind
		}
		return cfg, nil
	}
	start := &cobra.Command{
		Use:   "start",
		Short: "Serve portitor-manager: the firewalls' GUIs as tabs, at /fw/<name>/, and be the firewall clusters' witness",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			p, err := web.NewPortal(cfg)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			return p.Serve(ctx)
		},
	}
	start.Flags().StringVarP(&bind, "bind", "b", "", "listen address (overrides config)")
	root.AddCommand(start)

	root.AddCommand(&cobra.Command{
		Use:   "witness",
		Short: "Only be the witness of the firewall clusters given by add-witness, without the GUI",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			store, err := openStore(cfg)
			if err != nil {
				return err
			}
			if len(store.Witnesses()) == 0 {
				return fmt.Errorf("no witness strings in %s (portitor-manager add-witness, from sudo portitor witness-string on a cluster primary)", cfg.DataDir)
			}
			w, err := web.NewWitness(store.Witnesses())
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			w.Run(ctx)
			return nil
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "createadmin <user>",
		Short: "Make a portitor-manager user, or change their password (read from the terminal or standard input)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			store, err := openStore(cfg)
			if err != nil {
				return err
			}
			pw, err := readPassword()
			if err != nil {
				return err
			}
			if err := web.CreatePortalUser(store, args[0], pw); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "ok")
			return nil
		},
	})

	var addDesc, addFP string
	addFW := &cobra.Command{
		Use:   "add-firewall <name> <url>",
		Short: "Add or change a firewall by its GUI URL and certificate fingerprint (the GUI reads them over SSH)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			store, err := openStore(cfg)
			if err != nil {
				return err
			}
			f := web.PortalFirewall{Name: args[0], URL: args[1], Fingerprint: addFP, Description: addDesc}
			if err := web.CheckPortalFirewall(&f); err != nil {
				return err
			}
			return store.PutFirewall(f)
		},
	}
	addFW.Flags().StringVar(&addFP, "fingerprint", "", "SHA-256 of its tls_cert (sudo portitor fingerprint there)")
	addFW.Flags().StringVar(&addDesc, "description", "", "description")
	root.AddCommand(addFW)

	var accSSH, accSNMP []int
	access := &cobra.Command{
		Use:   "cluster-access <cluster>",
		Short: "Let this host's LAN reach a firewall cluster's hosts by SSH and SNMP on ports of its address (NAT rules in this host's own configuration, committed); ports 0 remove them",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			store, err := openStore(cfg)
			if err != nil {
				return err
			}
			if len(accSSH) != 2 || len(accSNMP) != 2 {
				return fmt.Errorf("--ssh and --snmp take two ports: the primary's and the secondary's")
			}
			ports := web.ClusterAccessPorts{SSH: [2]int{accSSH[0], accSSH[1]}, SNMP: [2]int{accSNMP[0], accSNMP[1]}}
			made, err := web.ClusterAccess(cmd.Context(), store, cfg.HostConfig, args[0], ports)
			if err != nil {
				return err
			}
			for _, m := range made {
				fmt.Fprintf(cmd.OutOrStdout(), "%s %s: %s port %d -> %s\n", m.Host, m.Service, m.Protocol, m.Port, m.To)
			}
			return nil
		},
	}
	d := web.DefaultClusterAccessPorts
	access.Flags().IntSliceVar(&accSSH, "ssh", d.SSH[:], "the ports for SSH to the primary and the secondary (0: none)")
	access.Flags().IntSliceVar(&accSNMP, "snmp", d.SNMP[:], "the ports for SNMP to the primary and the secondary (0: none)")
	root.AddCommand(access)

	root.AddCommand(&cobra.Command{
		Use:   "cli",
		Short: "portitor-manager's configuration CLI (the same as portitor cli on a firewall); it reads commands from stdin when that is not a terminal",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			store, err := openStore(cfg)
			if err != nil {
				return err
			}
			return runCLI(cmd.Context(), store.CLIEnv("console"))
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "list-firewalls",
		Short: "Print the firewalls and the firewall clusters' hosts (<cluster>/primary, <cluster>/secondary), one per line: name and URL (install.py reads them)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			store, err := openStore(cfg)
			if err != nil {
				return err
			}
			for _, f := range store.Firewalls() {
				fmt.Fprintln(cmd.OutOrStdout(), f.Name, f.URL)
			}
			for _, ha := range store.HAFirewalls() {
				for _, h := range []*web.PortalFirewall{ha.Primary, ha.Secondary} {
					if h != nil {
						fmt.Fprintln(cmd.OutOrStdout(), h.Name, h.URL)
					}
				}
			}
			return nil
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "add-witness <witness string>",
		Short: "Be the witness of a firewall cluster (sudo portitor witness-string on its primary)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			store, err := openStore(cfg)
			if err != nil {
				return err
			}
			return store.PutWitness(args[0])
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "upgrade-info",
		Short: "Print, as JSON, this release's version, the oldest release it updates from and its data layout (for install.py)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cur, oldest := web.DataLayout()
			return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
				"version":          buildinfo.Version,
				"min_upgrade_from": buildinfo.MinUpgradeFrom,
				"layout":           cur,
				"layout_oldest":    oldest,
			})
		},
	})
	root.AddCommand(&cobra.Command{
		Use:   "check",
		Short: "Check the configuration and ask each firewall's GUI for its version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := load()
			if err != nil {
				return err
			}
			p, err := web.NewPortal(cfg)
			if err != nil {
				return err
			}
			if len(p.Check(cmd.Context())) == 0 {
				fmt.Println("no firewalls")
			}
			bad := 0
			for _, st := range p.Check(cmd.Context()) {
				if st.Error != "" {
					bad++
					fmt.Printf("%-16s %s\n", st.Name, st.Error)
					continue
				}
				fmt.Printf("%-16s %s\n", st.Name, st.Version)
			}
			if bad > 0 {
				return fmt.Errorf("%d firewalls do not answer", bad)
			}
			return nil
		},
	})
	return root
}

// openStore opens the portal's configuration, taking in an older web.yaml's
// lists the first time.
func openStore(cfg *web.PortalConfig) (*web.PortalStore, error) {
	return web.OpenPortalConfigStore(cfg)
}
