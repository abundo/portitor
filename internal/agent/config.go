// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/abundo/portitor/internal/render"
)

// Config is /etc/portitor/agent.yaml.
type Config struct {
	// Listen is the management API address, e.g. "192.168.1.1:8443".
	Listen string `yaml:"listen"`
	// TokenFile holds the bearer token portitor-config authenticates with.
	TokenFile string `yaml:"token_file"`
	TLSCert   string `yaml:"tls_cert"`
	TLSKey    string `yaml:"tls_key"`
	// AllowFrom restricts which client addresses may call the API, besides
	// loopback (portitor-config on this host), which may always. The
	// same list feeds the anti-lockout rule, so these addresses keep
	// reaching the API whatever the pushed rules say.
	AllowFrom []string `yaml:"allow_from"`
	// AntiLockout adds an input accept rule for Listen's port, SSH (22)
	// and ConfigPort from AllowFrom in the default instance. Default true.
	AntiLockout *bool `yaml:"anti_lockout"`
	// ConfigPort is portitor-config's port on this host (the GUI, which
	// portitor-config elsewhere reaches too), kept open by the anti-lockout
	// rule. Default 8444; 0 leaves it out.
	ConfigPort *int `yaml:"config_port"`
	// DryRun renders and logs, but changes nothing. For development on a
	// machine that is not the firewall.
	DryRun bool `yaml:"dry_run"`
	// BindUser owns BIND's working directories (bind on Debian, named on
	// Fedora).
	BindUser string       `yaml:"bind_user"`
	Paths    render.Paths `yaml:"paths"`
	Units    render.Units `yaml:"units"`
	LogLevel string       `yaml:"log_level"`
	// ConsoleUser is the account the web console's shell and command tasks
	// (fwconfig.TaskCommand) run as. "none" turns both off.
	ConsoleUser string `yaml:"console_user"`

	token string
}

const DefaultConfigFile = "/etc/portitor/agent.yaml"

// LoadPaths reads the config for its paths alone, before the agent is set
// up (no token yet; no file: the defaults): `portitor-agent nic-name`, run
// by portitor-setup before `portitor-agent init`.
func LoadPaths(path string) (*Config, error) {
	cfg := &Config{}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	cfg.applyDefaults()
	return cfg, nil
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	tok, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("token: %w (run `portitor-agent init`)", err)
	}
	cfg.token = strings.TrimSpace(string(tok))
	if len(cfg.token) < 32 {
		return nil, errors.New("token is shorter than 32 characters")
	}
	return cfg, nil
}

func (c *Config) applyDefaults() {
	def := render.DefaultPaths()
	du := render.DefaultUnits()
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.TokenFile == "" {
		c.TokenFile = "/etc/portitor/agent.token"
	}
	if c.BindUser == "" {
		c.BindUser = "bind"
	}
	if c.ConsoleUser == "" {
		c.ConsoleUser = "portitor"
	}
	if c.Paths.EtcDir == "" {
		c.Paths.EtcDir = def.EtcDir
	}
	if c.Paths.StateDir == "" {
		c.Paths.StateDir = def.StateDir
	}
	if c.Paths.RunDir == "" {
		c.Paths.RunDir = def.RunDir
	}
	if c.Paths.BindCacheDir == "" {
		c.Paths.BindCacheDir = def.BindCacheDir
	}
	if c.Paths.BindZonesDir == "" {
		c.Paths.BindZonesDir = def.BindZonesDir
	}
	if c.Paths.BindRunDir == "" {
		c.Paths.BindRunDir = def.BindRunDir
	}
	for _, p := range []struct {
		v *string
		d string
	}{
		{&c.Paths.NftablesFile, def.NftablesFile},
		{&c.Paths.WireGuardDir, def.WireGuardDir},
		{&c.Paths.NamedConf, def.NamedConf},
		{&c.Paths.ChronyConf, def.ChronyConf},
		{&c.Paths.SnmpdConf, def.SnmpdConf},
		{&c.Paths.OpenVPNDir, def.OpenVPNDir},
		{&c.Paths.SystemdRunDir, def.SystemdRunDir},
		{&c.Paths.ConntrackdConf, def.ConntrackdConf},
		{&c.Paths.RsyslogConf, def.RsyslogConf},
		{&c.Paths.ResolvConf, def.ResolvConf},
		{&c.Paths.FRRDir, def.FRRDir},
		{&c.Paths.FRRRunDir, def.FRRRunDir},
		{&c.Paths.FRRStateDir, def.FRRStateDir},
		{&c.Paths.LinkDir, def.LinkDir},
		{&c.Units.DefaultNamed, du.DefaultNamed},
		{&c.Units.DefaultFRR, du.DefaultFRR},
		{&c.Units.DefaultChrony, du.DefaultChrony},
		{&c.Units.DefaultSnmpd, du.DefaultSnmpd},
		{&c.Units.DefaultOpenVPNFmt, du.DefaultOpenVPNFmt},
		{&c.Units.DefaultOpenVPNUDP, du.DefaultOpenVPNUDP},
		{&c.Units.DefaultOpenVPNTCP, du.DefaultOpenVPNTCP},
		{&c.Units.DefaultConntrackd, du.DefaultConntrackd},
		{&c.Units.DefaultRsyslog, du.DefaultRsyslog},
	} {
		if *p.v == "" {
			*p.v = p.d
		}
	}
	if c.Units.NamedFmt == "" {
		c.Units.NamedFmt = du.NamedFmt
	}
	if c.Units.DHCPDFmt == "" {
		c.Units.DHCPDFmt = du.DHCPDFmt
	}
	if c.Units.FRRFmt == "" {
		c.Units.FRRFmt = du.FRRFmt
	}
	if c.Units.ChronyFmt == "" {
		c.Units.ChronyFmt = du.ChronyFmt
	}
	if c.Units.SnmpdFmt == "" {
		c.Units.SnmpdFmt = du.SnmpdFmt
	}
	if c.Units.OpenVPNFmt == "" {
		c.Units.OpenVPNFmt = du.OpenVPNFmt
	}
	if c.Units.OpenVPNUDPFmt == "" {
		c.Units.OpenVPNUDPFmt = du.OpenVPNUDPFmt
	}
	if c.Units.OpenVPNTCPFmt == "" {
		c.Units.OpenVPNTCPFmt = du.OpenVPNTCPFmt
	}
	if c.Units.ConntrackdFmt == "" {
		c.Units.ConntrackdFmt = du.ConntrackdFmt
	}
	if c.Units.SuricataFmt == "" {
		c.Units.SuricataFmt = du.SuricataFmt
	}
	if c.Units.SuricataAppFmt == "" {
		c.Units.SuricataAppFmt = du.SuricataAppFmt
	}
	if c.Units.StrongSwanFmt == "" {
		c.Units.StrongSwanFmt = du.StrongSwanFmt
	}
}

func (c *Config) validate() error {
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls_cert and tls_key go together")
	}
	if c.TLSCert == "" && !c.DryRun {
		return errors.New("tls_cert/tls_key are required unless dry_run is set")
	}
	for _, a := range c.AllowFrom {
		if _, err := netip.ParsePrefix(a); err != nil {
			return fmt.Errorf("allow_from %q: %w", a, err)
		}
	}
	for _, f := range []string{c.Units.NamedFmt, c.Units.DHCPDFmt, c.Units.FRRFmt, c.Units.ChronyFmt, c.Units.SnmpdFmt, c.Units.ConntrackdFmt, c.Units.OpenVPNFmt, c.Units.DefaultOpenVPNFmt, c.Units.OpenVPNUDPFmt, c.Units.OpenVPNTCPFmt, c.Units.SuricataFmt, c.Units.SuricataAppFmt, c.Units.StrongSwanFmt} {
		if strings.Count(f, "%s") != 1 {
			return fmt.Errorf("unit %q must contain exactly one %%s", f)
		}
	}
	return nil
}

// isLoopback reports whether every address of p is a loopback address
// (127.0.0.0/8, ::1).
func isLoopback(p netip.Prefix) bool {
	if !p.Masked().Addr().IsLoopback() {
		return false
	}
	return p.Bits() >= 8 && (p.Addr().Is4() || p.Bits() == 128)
}

func (c *Config) antiLockout() *render.AntiLockout {
	if c.AntiLockout != nil && !*c.AntiLockout {
		return nil
	}
	// Loopback needs no rule: the input chain accepts iif "lo" first.
	var from []string
	for _, a := range c.AllowFrom {
		if p, err := netip.ParsePrefix(a); err == nil && isLoopback(p) {
			continue
		}
		from = append(from, a)
	}
	if len(from) == 0 {
		return nil
	}
	port := 8443
	if i := strings.LastIndex(c.Listen, ":"); i >= 0 {
		fmt.Sscanf(c.Listen[i+1:], "%d", &port)
	}
	configPort := 8444
	if c.ConfigPort != nil {
		configPort = *c.ConfigPort
	}
	return &render.AntiLockout{Port: port, SSHPort: 22, ConfigPort: configPort, AllowFrom: from}
}
