// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Cluster access (dev/design-manager-host.md, part 4): on the manager's host,
// NAT rules in the host's own configuration let its LAN reach each host of a
// firewall cluster by SSH and SNMP on ports of the LAN address, the traffic
// masqueraded out of the interface towards their management addresses. They
// are ordinary NAT rules, marked by their description; writing them again
// replaces them. portitor-manager writes them as the host's console admin
// (portitor-config api and commit, same user), so its admins configure that
// much of the host.

// ClusterAccessPorts are the ports on the LAN address: index 0 the primary's,
// 1 the secondary's; 0 maps none.
type ClusterAccessPorts struct {
	SSH  [2]int `json:"ssh"`
	SNMP [2]int `json:"snmp"`
}

// DefaultClusterAccessPorts maps by port, not by alias address.
var DefaultClusterAccessPorts = ClusterAccessPorts{SSH: [2]int{2201, 2202}, SNMP: [2]int{16101, 16102}}

// ClusterAccessRule is one mapping made.
type ClusterAccessRule struct {
	Host     string `json:"host"` // primary or secondary
	Service  string `json:"service"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	To       string `json:"to"`
}

// clusterAccessPrefix starts the description of the rules of cluster name.
func clusterAccessPrefix(name string) string { return "cluster access " + name + ": " }

// clusterAccessPlan is the NAT rules for the cluster's hosts at addrs
// (primary, secondary), in on lan, masqueraded out of mgmt. Pure.
func clusterAccessPlan(name string, addrs [2]netip.Addr, ports ClusterAccessPorts, lan []string, mgmt string) ([]map[string]any, []ClusterAccessRule, error) {
	used := map[int]string{}
	var rules []map[string]any
	var made []ClusterAccessRule
	var to []string
	roles := [2]string{"primary", "secondary"}
	for i, a := range addrs {
		for _, s := range []struct {
			svc, proto string
			port, dst  int
		}{{"ssh", "tcp", ports.SSH[i], 22}, {"snmp", "udp", ports.SNMP[i], 161}} {
			if s.port == 0 {
				continue
			}
			if s.port < 1 || s.port > 65535 {
				return nil, nil, fmt.Errorf("port %d", s.port)
			}
			if !a.IsValid() {
				return nil, nil, fmt.Errorf("the cluster has no %s host", roles[i])
			}
			if o, ok := used[s.port]; ok {
				return nil, nil, fmt.Errorf("port %d is given twice (%s)", s.port, o)
			}
			used[s.port] = roles[i] + " " + s.svc
			rules = append(rules, map[string]any{"kind": "dnat", "in-interfaces": lan, "protocol": s.proto,
				"dst-ports": strconv.Itoa(s.port), "to-addr": a.String(), "to-port": s.dst, "enabled": true,
				"description": clusterAccessPrefix(name) + roles[i] + " " + s.svc})
			made = append(made, ClusterAccessRule{Host: roles[i], Service: s.svc, Protocol: s.proto, Port: s.port, To: a.String()})
			if !slices.Contains(to, a.String()) {
				to = append(to, a.String())
			}
		}
	}
	if len(rules) > 0 {
		rules = append(rules, map[string]any{"kind": "masquerade", "out-interfaces": []string{mgmt}, "dst-addrs": to,
			"enabled": true, "description": clusterAccessPrefix(name) + "masquerade"})
	}
	return rules, made, nil
}

// hostAddr is the address of a cluster host's URL, which must be one.
func hostAddr(f *PortalFirewall) (netip.Addr, error) {
	if f == nil {
		return netip.Addr{}, nil
	}
	u, err := url.Parse(f.URL)
	if err != nil {
		return netip.Addr{}, err
	}
	a, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s: an address is needed, not %q", f.Name, u.Hostname())
	}
	return a, nil
}

// hostConfig runs portitor-config on this host, with its config.yaml
// cfgFile, as the console admin.
type hostConfig string

func (h hostConfig) run(ctx context.Context, args ...string) ([]byte, error) {
	if h == "" {
		return nil, errors.New("this portitor-manager's host runs no firewall of its own (manager.yaml host_config)")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	bin := filepath.Join(filepath.Dir(exe), "portitor-config")
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, append([]string{"-f", string(h)}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("portitor-config %s: %s", args[0], msg)
	}
	return out.Bytes(), nil
}

func (h hostConfig) api(ctx context.Context, method, path string, body any, into any) error {
	args := []string{"api", method, path}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		args = append(args, string(b))
	}
	out, err := h.run(ctx, args...)
	if err != nil || into == nil {
		return err
	}
	return json.Unmarshal(out, into)
}

// ClusterAccess writes the cluster's access rules into this host's
// configuration (portitor-config with hostCfg, manager.yaml's host_config),
// in place of those written before, and commits.
func ClusterAccess(ctx context.Context, store *PortalStore, hostCfg, name string, ports ClusterAccessPorts) ([]ClusterAccessRule, error) {
	h := hostConfig(hostCfg)
	ha, ok := store.HAFirewall(name)
	if !ok {
		return nil, fmt.Errorf("no firewall cluster %q", name)
	}
	var addrs [2]netip.Addr
	for i, h := range []*PortalFirewall{ha.Primary, ha.Secondary} {
		a, err := hostAddr(h)
		if err != nil {
			return nil, err
		}
		addrs[i] = a
	}
	var ifaces []struct {
		Name  string `json:"name"`
		Label string `json:"label"`
	}
	if err := h.api(ctx, http.MethodGet, "/api/config/candidate/interface", nil, &ifaces); err != nil {
		return nil, err
	}
	var lan []string
	mgmt := ""
	for _, i := range ifaces {
		switch i.Label {
		case labelLAN:
			lan = append(lan, i.Name)
		case labelMgmt:
			mgmt = i.Name
		}
	}
	if len(lan) == 0 {
		return nil, errors.New("this host has no interface labelled LAN")
	}
	if mgmt == "" {
		mgmt = lan[0] // one interface: the firewalls are on the LAN
	}
	rules, made, err := clusterAccessPlan(name, addrs, ports, lan, mgmt)
	if err != nil {
		return nil, err
	}
	var old []map[string]any
	if err := h.api(ctx, http.MethodGet, "/api/config/candidate/firewall/nat/rule", nil, &old); err != nil {
		return nil, err
	}
	for _, r := range old {
		if d, _ := r["description"].(string); strings.HasPrefix(d, clusterAccessPrefix(name)) {
			if err := h.api(ctx, http.MethodDelete, fmt.Sprintf("/api/config/candidate/firewall/nat/rule=%v", r["id"]), nil, nil); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range rules {
		if err := h.api(ctx, http.MethodPost, "/api/config/candidate/firewall/nat/rule", r, nil); err != nil {
			return nil, err
		}
	}
	if _, err := h.run(ctx, "commit", "--confirm", "0"); err != nil {
		return nil, err
	}
	slog.Info("portal: cluster access written", "cluster", name, "rules", len(made))
	return made, nil
}

func (p *Portal) handleClusterAccess(w http.ResponseWriter, r *http.Request) {
	ports := DefaultClusterAccessPorts
	if err := readBody(r, &ports); err != nil {
		portalError(w, r, http.StatusBadRequest, "bad request")
		return
	}
	made, err := ClusterAccess(r.Context(), p.store, p.cfg.HostConfig, r.PathValue("name"), ports)
	if err != nil {
		portalError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	portalJSON(w, map[string]any{"rules": made})
}
