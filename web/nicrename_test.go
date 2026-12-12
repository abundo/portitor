// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/models"
)

// nicHostAgent is a fleetAgent with NICs, which takes the names it is
// told a NIC may have and, like the agent, renames a NIC at an apply whose
// document names it so.
type nicHostAgent struct {
	*fleetAgent
	mu      sync.Mutex
	nics    []agentapi.NICStatus
	allowed map[string][]string // MAC -> names
	fail    bool                // RenameNIC fails
}

func newNICHost(nics ...agentapi.NICStatus) *nicHostAgent {
	return &nicHostAgent{fleetAgent: &fleetAgent{}, nics: nics, allowed: map[string][]string{}}
}

func (h *nicHostAgent) Status(ctx context.Context) (*agentapi.Status, error) {
	st, err := h.fleetAgent.Status(ctx)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	st.NICs = slices.Clone(h.nics)
	return st, nil
}

func (h *nicHostAgent) RenameNIC(_ context.Context, req agentapi.NICRenameRequest) (*agentapi.NICNamesResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fail {
		return nil, errors.New("agent says no")
	}
	h.allowed[req.MAC] = append(h.allowed[req.MAC], req.From, req.Name)
	return &agentapi.NICNamesResponse{}, nil
}

func (h *nicHostAgent) Apply(ctx context.Context, doc fwconfig.Document, confirm int) (*agentapi.ApplyResult, error) {
	res, err := h.fleetAgent.Apply(ctx, doc, confirm)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, in := range doc.Instances {
		for _, ifc := range in.Interfaces {
			for i, n := range h.nics {
				if slices.Contains(h.allowed[n.PermMAC], ifc.Name) {
					h.nics[i].Name = ifc.Name
				}
			}
		}
	}
	return res, nil
}

func (h *nicHostAgent) nicName(mac string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, n := range h.nics {
		if n.PermMAC == mac {
			return n.Name
		}
	}
	return ""
}

const (
	wanMAC    = "bc:24:11:00:00:01"
	lanMAC    = "bc:24:11:00:00:02"
	sharedMAC = "ae:1a:30:05:53:22"
)

// nicRenameEnv is a firewall with the physical interfaces ens18, used by a
// rule, and ens19, committed.
func nicRenameEnv(t *testing.T) (*testEnv, *nicHostAgent, string) {
	t.Helper()
	env, agents, _ := twoFirewalls(t)
	// ens18 has a cluster's shared address set: it is known by its own.
	host := newNICHost(agentapi.NICStatus{Name: "ens18", MAC: sharedMAC, PermMAC: wanMAC, Up: true, Addresses: []string{}},
		agentapi.NICStatus{Name: "ens19", MAC: lanMAC, PermMAC: lanMAC, Up: true, Addresses: []string{}})
	host.fleetAgent = agents[1]
	env.srv.newAgent = func(f *models.Firewall) (agentAPI, error) { return host, nil }
	env.post("instance=main/interface", map[string]any{"type": "physical", "name": "ens18", "enabled": true})
	env.post("instance=main/interface", map[string]any{"type": "physical", "name": "ens19", "enabled": true})
	env.post("instance=main/firewall/rules/rule", map[string]any{"chain": "input", "action": "accept", "in-interfaces": []string{"ens18"}})
	env.commit()
	return env, host, env.firstFirewall().Name
}

func (env *testEnv) nicAction(fw string, body any) *httptest.ResponseRecorder {
	env.t.Helper()
	return env.do("POST", "/api/config/candidate/system/firewall="+fw+"?action=rename-nic", body)
}

func TestNICRename(t *testing.T) {
	env, host, fw := nicRenameEnv(t)
	for _, c := range []struct {
		what string
		body map[string]any
		want string
	}{
		{"a kernel-style name", map[string]any{"interface": "ens18", "name": "eth3"}, "kernel"},
		{"no such interface", map[string]any{"interface": "nosuch", "name": "wan"}, "no physical interface"},
		{"a name in use", map[string]any{"interface": "ens18", "name": "ens19"}, ""},
	} {
		if rec := env.nicAction(fw, c.body); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s: %d %s", c.what, rec.Code, rec.Body)
		}
	}
	// A zone of the name: refused before any host is told.
	env.post("instance=main/interface-zone", map[string]any{"name": "wan"})
	env.commit()
	if rec := env.nicAction(fw, map[string]any{"interface": "ens18", "name": "wan"}); rec.Code != http.StatusBadRequest || len(host.allowed) != 0 {
		t.Fatalf("a zone's name: %d %s, told %v", rec.Code, rec.Body, host.allowed)
	}
	env.mustCfg("DELETE", "instance=main/interface-zone=wan", nil)
	env.commit()
	// An agent that refuses: the configuration is left alone.
	host.fail = true
	if rec := env.nicAction(fw, map[string]any{"interface": "ens18", "name": "wan"}); rec.Code == http.StatusOK || env.node("interface=ens18") == nil {
		t.Fatalf("the agent refused: %d %s", rec.Code, rec.Body)
	}
	host.fail = false

	if rec := env.nicAction(fw, map[string]any{"interface": "ens18", "name": "wan"}); rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	// Told by the NIC's own address; nothing on the host changes before
	// the commit.
	if !slices.Contains(host.allowed[wanMAC], "wan") || !slices.Contains(host.allowed[wanMAC], "ens18") || host.nicName(wanMAC) != "ens18" {
		t.Fatalf("told %v, NIC %s", host.allowed, host.nicName(wanMAC))
	}
	// The configuration is renamed with what names it, and takes other
	// changes.
	if env.node("interface=wan") == nil || env.node("interface=ens18") != nil {
		t.Fatal("not renamed in the candidate")
	}
	var rules []map[string]any
	env.read("candidate", "instance=main/firewall/rules/rule", &rules)
	if !slices.ContainsFunc(rules, func(r map[string]any) bool { return slices.Contains(toStrings(r["in-interfaces"]), "wan") }) {
		t.Errorf("the rule: %v", rules)
	}
	env.put("instance=main/interface=ens19/description", "lan side")
	env.commit()
	if host.nicName(wanMAC) != "wan" {
		t.Errorf("the commit didn't rename the NIC: %s", host.nicName(wanMAC))
	}
	// Renamed again: the action, not an edit.
	if rec := env.nicAction(fw, map[string]any{"interface": "wan", "name": "outside"}); rec.Code != http.StatusOK {
		t.Fatalf("again: %d %s", rec.Code, rec.Body)
	}
}

func toStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// In a cluster each host's NIC is told, the secondary's by its own name
// there, and the commit renames both.
func TestNICRenameCluster(t *testing.T) {
	env, agents, pair := haPairConfigured(t)
	prim := newNICHost(agentapi.NICStatus{Name: "ens18", MAC: sharedMAC, PermMAC: wanMAC, Addresses: []string{}})
	sec := newNICHost(agentapi.NICStatus{Name: "enp1s0", MAC: sharedMAC, PermMAC: "bc:24:11:00:01:01", Addresses: []string{}})
	prim.fleetAgent, sec.fleetAgent = agents[1], agents[pair]
	env.srv.newAgent = func(f *models.Firewall) (agentAPI, error) {
		if f.ID == pair {
			return sec, nil
		}
		return prim, nil
	}
	env.post("instance=main/interface", map[string]any{"type": "physical", "name": "ens18", "enabled": true})
	env.commit()
	fw := env.firewall(1).Name

	if rec := env.nicAction(fw, map[string]any{"interface": "ens18", "name": "wan"}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no NIC named ens18") || len(prim.allowed) != 0 {
		t.Fatalf("without the secondary's device: %d %s, told %v", rec.Code, rec.Body, prim.allowed)
	}
	if rec := env.nicAction(env.firewall(pair).Name, map[string]any{"interface": "ens18", "name": "wan", "secondary-device": "enp1s0"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("on the secondary: %d %s", rec.Code, rec.Body)
	}
	if rec := env.nicAction(fw, map[string]any{"interface": "ens18", "name": "wan", "secondary-device": "enp1s0"}); rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if !slices.Contains(sec.allowed["bc:24:11:00:01:01"], "enp1s0") {
		t.Errorf("the secondary's: %v", sec.allowed)
	}
	env.commit()
	if prim.nicName(wanMAC) != "wan" || sec.nicName("bc:24:11:00:01:01") != "wan" {
		t.Errorf("after the commit: %s, %s", prim.nicName(wanMAC), sec.nicName("bc:24:11:00:01:01"))
	}
}

// An edit may not rename a physical interface named after a NIC a host has
// reported (only the rename-nic action does), but may correct a port's
// name no host has.
func TestNICRenameByEdit(t *testing.T) {
	env, _, _ := nicRenameEnv(t)
	env.post("instance=main/interface", map[string]any{"type": "physical", "name": "ens99", "enabled": true})
	if err := env.srv.rec.RememberNICs(env.firstFirewall().ID, []string{"ens18", "ens19", "ens20"}); err != nil {
		t.Fatal(err)
	}
	rec := env.cfg("POST", "instance=main/interface=ens18?action=rename", map[string]any{"keys": []string{"wan"}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "rename-nic") {
		t.Fatalf("a known NIC: %d %s", rec.Code, rec.Body)
	}
	if rec := env.cfg("POST", "instance=main/interface=ens99?action=rename", map[string]any{"keys": []string{"ens20"}}); rec.Code != http.StatusOK {
		t.Fatalf("a port no host has: %d %s", rec.Code, rec.Body)
	}
}
