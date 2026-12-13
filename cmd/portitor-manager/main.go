// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// portitor-manager is the manager of the firewalls: their GUIs, with a
// configuration of its own, and the witness of firewall clusters. Run as "portitor-config" (a
// symlink) it is portitor-config: the firewall's own configuration, its
// data, GUI and API, on the firewall. See AGENTS.md.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/abundo/portitor/internal/buildinfo"
	"github.com/abundo/portitor/models"
	"github.com/abundo/portitor/web"
)

func main() {
	root := portalCommand()
	switch filepath.Base(os.Args[0]) {
	case "portitor-config":
		root = configCommand()
	case "portitor-web":
		// The manager's name before 1.1.0, kept as a symlink until 1.2.0.
		fmt.Fprintln(os.Stderr, "portitor-web is now portitor-manager; the old name goes away in 1.2.0")
	}
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

// setLogging sets the log level of every command.
func setLogging(debug *bool) func(*cobra.Command, []string) {
	return func(cmd *cobra.Command, args []string) {
		level := slog.LevelInfo
		if *debug {
			level = slog.LevelDebug
		}
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	}
}

// configCommand is portitor-config's.
func configCommand() *cobra.Command {
	var configFile, bind string
	var debug bool
	root := &cobra.Command{
		Use:           "portitor-config",
		Short:         "Portitor: the firewall's configuration, GUI and API",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       buildinfo.Version,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			setLogging(&debug)(cmd, args)
			warnMoved(cmd)
		},
	}
	root.PersistentFlags().StringVarP(&configFile, "config", "f", web.DefaultLocalConfigFile, "config file")
	root.PersistentFlags().BoolVarP(&debug, "debug", "d", false, "debug logging")

	load := func() (*web.Config, *web.Server, error) {
		cfg, err := web.LoadConfig(configFile)
		if err != nil {
			return nil, nil, err
		}
		cfg.Local = true
		if bind != "" {
			cfg.Bind = bind
		}
		if err := runAsOwner(cfg); err != nil {
			return nil, nil, err
		}
		if err := web.CheckDataDir(cfg); err != nil {
			return nil, nil, err
		}
		srv := web.NewServer(cfg)
		// A data directory this release can't read is refused before
		// anything is served or asked.
		if err := srv.Ready(); err != nil {
			return nil, nil, err
		}
		return cfg, srv, nil
	}

	start := &cobra.Command{
		Use:   "start",
		Short: "Serve the GUI and API",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, srv, err := load()
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			return srv.Serve(ctx)
		},
	}
	start.Flags().StringVarP(&bind, "bind", "b", "", "listen address (overrides config)")
	root.AddCommand(start)

	root.AddCommand(&cobra.Command{
		Use:   "migrate",
		Short: "Check that this release can read the data directory (a new one is made); install.py runs it after an update",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, _, err := load()
			return err
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "createadmin <username>",
		Short: "Create a user, or reset an existing user's password",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, srv, err := load()
			if err != nil {
				return err
			}
			pw, err := readPassword()
			if err != nil {
				return err
			}
			if err := web.CreateUser(srv, args[0], pw); err != nil {
				return err
			}
			fmt.Println("user", args[0], "saved")
			return nil
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "reset-2fa <username>",
		Short: "Turn off a user's two-factor login (a lost phone and recovery codes)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, srv, err := load()
			if err != nil {
				return err
			}
			if err := web.ResetTOTP(srv, args[0]); err != nil {
				return err
			}
			fmt.Println("two-factor login of", args[0], "turned off")
			return nil
		},
	})

	addConsoleCommands(root, load)

	var agentURL, agentTokenFile, agentFingerprint string
	setAgent := &cobra.Command{
		Use:   "set-agent",
		Short: "Set the first firewall's agent (portitor-config: its own agent)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			_, srv, err := load()
			if err != nil {
				return err
			}
			var tok []byte
			if agentTokenFile == "-" {
				tok, err = io.ReadAll(os.Stdin)
			} else {
				tok, err = os.ReadFile(agentTokenFile)
			}
			if err != nil {
				return err
			}
			return web.SetAgent(srv, agentURL, strings.TrimSpace(string(tok)), agentFingerprint)
		},
	}
	setAgent.Flags().StringVar(&agentURL, "url", "https://127.0.0.1:8443", "agent API")
	setAgent.Flags().StringVar(&agentTokenFile, "token-file", "/etc/portitor/agent.token", "agent token file (-: standard input)")
	setAgent.Flags().StringVar(&agentFingerprint, "fingerprint", "", "agent certificate SHA-256")
	root.AddCommand(setAgent)

	var importName string
	importVF := &cobra.Command{
		Use:   "import-vf <bundle.json>",
		Short: "Add a virtual firewall from a bundle; into a new installation, the host's configuration",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, srv, err := load()
			if err != nil {
				return err
			}
			problems, err := web.ImportBundleFile(cmd.Context(), srv, args[0], importName)
			if err != nil {
				return err
			}
			for _, p := range problems {
				fmt.Fprintln(cmd.ErrOrStderr(), "problem:", p)
			}
			fmt.Fprintln(cmd.OutOrStdout(), "imported")
			return nil
		},
	}
	importVF.Flags().StringVar(&importName, "name", "", "its name here (default: the bundle's)")
	root.AddCommand(importVF)

	var allAgents bool
	agentURLCmd := &cobra.Command{
		Use:   "agent-url",
		Short: "Print the first firewall's agent URL, or with --all every firewall's, one per line (install.py updates those hosts)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			_, srv, err := load()
			if err != nil {
				return err
			}
			urls, err := srv.AgentURLs(allAgents)
			if err != nil {
				return err
			}
			for _, u := range urls {
				fmt.Println(u)
			}
			return nil
		},
	}
	agentURLCmd.Flags().BoolVar(&allAgents, "all", false, "every firewall's agent URL")
	root.AddCommand(agentURLCmd)

	var bo web.BootstrapOptions
	var tokenFile, address, wanAddress, gateway, dhcpRange, dhcpDNS, defaultRoute, resolverDNS, portalAddress string
	bootstrap := &cobra.Command{
		Use:   "bootstrap",
		Short: "Configure and deploy this new firewall (the installer ISO's first boot)",
		Long: `Stores the agent settings, configures the LAN interface with its address
(or DHCP, without a default route when there is a WAN, unless
--default-route lan with a DHCP WAN, which then takes none), the WAN interface
(static or DHCP) and the default route, describes them as LAN and WAN,
accepts the GUI port, SSH and ping from the LAN and forwarding from the LAN
to the WAN, masquerades on the WAN, serves --dhcp-range on the static LAN
(if given), and deploys.
Every other interface of the firewall is imported as it is. Refused once
anything has been deployed, unless --reconfigure (portitor-setup run again):
then the LAN and WAN get exactly these settings, the IPv4 default route is
--gateway or none, the GUI, SSH and ping rules are enabled on the LAN, the
forward and masquerade rules move to the new LAN and WAN, and the agent
settings are kept unless --agent-fingerprint is given.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			_, srv, err := load()
			if err != nil {
				return err
			}
			if bo.LAN == "" || address == "" {
				return fmt.Errorf("--lan and --address are required")
			}
			if bo.AgentFingerprint != "" {
				var tok []byte
				if tokenFile == "-" {
					// The inherited stdin: another user can't reopen root's
					// pipe through /dev/stdin.
					tok, err = io.ReadAll(os.Stdin)
				} else {
					tok, err = os.ReadFile(tokenFile)
				}
				if err != nil {
					return err
				}
				bo.AgentToken = strings.TrimSpace(string(tok))
			}
			if address != "dhcp" {
				if bo.Address, err = netip.ParsePrefix(address); err != nil {
					return fmt.Errorf("--address: %w", err)
				}
			}
			if wanAddress != "" {
				if bo.WANAddress, err = netip.ParsePrefix(wanAddress); err != nil {
					return fmt.Errorf("--wan-address: %w", err)
				}
			}
			bo.Manager = bo.ManagerPort != 0
			if portalAddress != "" && portalAddress != "dhcp" {
				if bo.PortalAddress, err = netip.ParsePrefix(portalAddress); err != nil {
					return fmt.Errorf("--portal-address: %w", err)
				}
			}
			switch defaultRoute {
			case "wan":
			case "lan":
				bo.DefaultRouteLAN = !bo.Manager // the manager's LAN has it unless the portal does
			case "portal":
				bo.PortalDefaultRoute = true
			default:
				return fmt.Errorf("--default-route: lan, wan or portal, not %q", defaultRoute)
			}
			if gateway != "" {
				if bo.Gateway, err = netip.ParseAddr(gateway); err != nil {
					return fmt.Errorf("--gateway: %w", err)
				}
			}
			if dhcpRange != "" {
				if bo.DHCPStart, bo.DHCPEnd, err = web.ParseDHCPRange(dhcpRange); err != nil {
					return fmt.Errorf("--dhcp-range: %w", err)
				}
			}
			for _, d := range strings.FieldsFunc(dhcpDNS, func(r rune) bool { return r == ',' || r == ' ' }) {
				ip, err := netip.ParseAddr(d)
				if err != nil {
					return fmt.Errorf("--dhcp-dns: %w", err)
				}
				bo.DHCPDNS = append(bo.DHCPDNS, ip)
			}
			for _, d := range strings.FieldsFunc(resolverDNS, func(r rune) bool { return r == ',' || r == ' ' }) {
				ip, err := netip.ParseAddr(d)
				if err != nil {
					return fmt.Errorf("--dns: %w", err)
				}
				bo.ResolverDNS = append(bo.ResolverDNS, ip)
			}
			return printDeployment(web.Bootstrap(cmd.Context(), srv, bo))
		},
	}
	bf := bootstrap.Flags()
	bf.StringVar(&bo.AgentURL, "agent-url", "https://127.0.0.1:8443", "agent API")
	bf.StringVar(&tokenFile, "agent-token-file", "/etc/portitor/agent.token", "agent token file, - for stdin")
	bf.StringVar(&bo.AgentFingerprint, "agent-fingerprint", "", "agent certificate SHA-256 (from portitor-agent init)")
	bf.StringVar(&bo.LAN, "lan", "", "LAN interface")
	bf.StringVar(&address, "address", "", "LAN address with prefix length, e.g. 192.168.1.1/24, or dhcp")
	bf.StringVar(&bo.WAN, "wan", "", "WAN interface (optional)")
	bf.StringVar(&wanAddress, "wan-address", "", "static WAN address with prefix length (default: DHCP)")
	bf.StringVar(&gateway, "gateway", "", "default gateway (optional; on the WAN if it is static, else on the static LAN)")
	bf.StringVar(&defaultRoute, "default-route", "wan", "which DHCP interface takes the default route when both the LAN and the WAN use DHCP: lan or wan (on the manager's host: lan or portal, the interface with the default route)")
	bf.StringVar(&dhcpRange, "dhcp-range", "", "DHCP server on the static LAN, e.g. 192.168.1.100-192.168.1.199 (optional)")
	bf.StringVar(&dhcpDNS, "dhcp-dns", "", "DNS servers DHCP hands out, comma separated (default: the firewall, if its DNS listens on the LAN)")
	bf.StringVar(&resolverDNS, "dns", "", "DNS servers of the firewall's own resolver (/etc/resolv.conf), comma separated, up to three (optional)")
	bf.BoolVar(&bo.ResolverDHCP, "dns-from-dhcp", false, "the firewall's own resolver follows the DNS servers of the DHCP lease of the WAN (else the LAN), as --dns until it has them")
	bf.IntVar(&bo.GUIPort, "gui-port", 443, "port to open for the GUI on the LAN, 0 for none")
	bf.BoolVar(&bo.Reconfigure, "reconfigure", false, "change the LAN and WAN of a deployed installation")
	bf.IntVar(&bo.ManagerPort, "manager-port", 0, "portitor-manager's port: this is the manager's host (no WAN, DHCP server or DNS); opened with SSH and the GUI on the LAN")
	bf.StringVar(&bo.Portal, "portal", "", "with --manager-port: the LAN where users browse portitor-manager, when --lan is the management network")
	bf.StringVar(&portalAddress, "portal-address", "", "the portal LAN's address with prefix length, or dhcp (default)")
	root.AddCommand(bootstrap)

	root.AddCommand(&cobra.Command{
		Use:   "fingerprint",
		Short: "Print the SHA-256 fingerprint of tls_cert, which portitor-manager and the cluster peer pin",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := web.LoadConfig(configFile)
			if err != nil {
				return err
			}
			fp, err := web.CertFingerprint(cfg.TLSCert)
			if err != nil {
				return err
			}
			fmt.Println(fp)
			return nil
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "portal-info",
		Short: "Print as JSON what portitor-manager needs of this firewall: portitor-config's port and certificate fingerprint (portitor-manager reads it over SSH)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := web.LoadConfig(configFile)
			if err != nil {
				return err
			}
			info, err := web.ReadPortalInfo(cfg)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(info)
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "secondary-info",
		Short: "On a new host: print as JSON what a cluster primary needs to add it as its secondary, with the agent's token (portitor-manager reads it over SSH)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, srv, err := load()
			if err != nil {
				return err
			}
			info, err := web.ReadSecondaryInfo(srv, cfg)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(info)
		},
	})

	var externalWitness bool
	addSecondary := &cobra.Command{
		Use:   "add-secondary",
		Short: "On a cluster primary: add the host of secondary-info's JSON (standard input; address filled in) as its secondary, and commit the cluster",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			// load first: it may run this again as the service user,
			// which then reads the standard input.
			_, srv, err := load()
			if err != nil {
				return err
			}
			var info web.SecondaryInfo
			if err := json.NewDecoder(io.LimitReader(os.Stdin, 1<<16)).Decode(&info); err != nil {
				return fmt.Errorf("standard input: %w", err)
			}
			if err := web.AddSecondary(cmd.Context(), srv, info, externalWitness); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s is the cluster secondary.\n", info.Name)
			return nil
		},
	}
	addSecondary.Flags().BoolVar(&externalWitness, "external-witness", false, "the cluster's witness is a third host's (portitor-manager): witness-string then prints its string")
	root.AddCommand(addSecondary)

	root.AddCommand(&cobra.Command{
		Use:   "mib",
		Short: "Print PORTITOR-MIB, the state's MIB for SNMP, under snmp.base_oid",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := web.LoadConfig(configFile)
			if err != nil {
				return err
			}
			text, err := web.MIBText(cfg)
			if err != nil {
				return err
			}
			fmt.Print(text)
			return nil
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "witness-string",
		Short: "Print the firewall cluster's witness string, for its external witness (portitor-manager add-witness)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			_, srv, err := load()
			if err != nil {
				return err
			}
			str, err := web.WitnessString(srv)
			if err != nil {
				return err
			}
			fmt.Println(str)
			return nil
		},
	})

	var force bool
	promote := &cobra.Command{
		Use:   "promote",
		Short: "Make this cluster secondary the primary, its primary lost, and commit",
		Long: `Run on the HA secondary whose primary is lost. Its copy of the
configuration becomes the pair's: the instances and tasks move to it, with
the two hosts' values swapped (addresses and peer addresses, router ids,
NETs, VRRP priorities), the old primary becomes the secondary, and it commits.
The old primary, back, stays fenced until this host catches it up.
Refused while this host's agent hears the primary, unless --force.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			_, srv, err := load()
			if err != nil {
				return err
			}
			res, err := web.PromoteHere(cmd.Context(), srv, force)
			if res != nil {
				for _, d := range res.Deployments {
					fmt.Printf("%d %s %s\n", d.FirewallID, d.Status, d.Message)
				}
			}
			if err != nil {
				return err
			}
			fmt.Println("promoted: this host is the primary, commit", res.Commit)
			return nil
		},
	}
	promote.Flags().BoolVar(&force, "force", false, "promote even though the agent hears the primary")
	root.AddCommand(promote)
	markMoved(root)
	if os.Getenv(viaEnv) != "" {
		// Run by portitor: its help and messages name portitor.
		root.Use = "portitor"
	}
	return root
}

// printDeployment prints a bootstrap's result.
func printDeployment(dep *models.Deployment, err error) error {
	if dep != nil && dep.Log != "" {
		fmt.Println(dep.Log)
	}
	if err != nil {
		return err
	}
	fmt.Println("deployed generation", dep.Generation)
	return nil
}

// readPassword prompts on a terminal, or reads one line from stdin.
func readPassword() (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "Password: ")
		a, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		fmt.Fprint(os.Stderr, "Again: ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		if string(a) != string(b) {
			return "", fmt.Errorf("passwords differ")
		}
		return string(a), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
