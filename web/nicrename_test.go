// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/models"
)

// nicHostAgent is a fleetAgent with NICs, NIC names at boot and a boot
// time: reboot gives the NICs their names.
type nicHostAgent struct {
	*fleetAgent
	mu    sync.Mutex
	nics  []agentapi.NICStatus
	names map[string]string // MAC -> name at boot
	boot  time.Time
}

func newNICHost(nics ...agentapi.NICStatus) *nicHostAgent {
	return &nicHostAgent{fleetAgent: &fleetAgent{}, nics: nics, names: map[string]string{}, boot: time.Now().Add(-time.Hour)}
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

func (h *nicHostAgent) System(context.Context) (*agentapi.SystemStatus, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.boot
	return &agentapi.SystemStatus{BootTime: &b}, nil
}

func (h *nicHostAgent) NICNames(context.Context) (*agentapi.NICNamesResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := &agentapi.NICNamesResponse{Names: []fwconfig.NICName{}}
	for mac, n := range h.names {
		out.Names = append(out.Names, fwconfig.NICName{MAC: mac, Name: n})
	}
	return out, nil
}

func (h *nicHostAgent) RenameNIC(_ context.Context, req agentapi.NICRenameRequest) (*agentapi.NICNamesResponse, error) {
	h.mu.Lock()
	if req.Name == "" {
		delete(h.names, req.MAC)
	} else {
		h.names[req.MAC] = req.Name
	}
	h.mu.Unlock()
	return h.NICNames(context.Background())
}

// reboot gives the NICs their names at boot.
func (h *nicHostAgent) reboot() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.boot = time.Now()
	for i := range h.nics {
		if n := h.names[h.nics[i].PermMAC]; n != "" {
			h.nics[i].Name = n
		}
	}
}

const (
	wanMAC = "bc:24:11:00:00:01"
	lanMAC    = "bc:24:11:00:00:02"
	sharedMAC = "ae:1a:30:05:53:22"
)

// nicRenameEnv is a firewall with the physical interface ens18, used by a
// rule, committed.
func nicRenameEnv(t *testing.T) (*testEnv, *nicHostAgent, string) {
	t.Helper()
	env, agents, _ := twoFirewalls(t)
	// The NICs have a cluster's shared address set: the name at boot is
	// matched by their own.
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

func (env *testEnv) nicAction(fw, action string, body any) *httptest.ResponseRecorder {
	env.t.Helper()
	method := "POST"
	if action == "nic-rename-status" {
		method = "GET"
	}
	return env.do(method, "/api/config/candidate/system/firewall="+fw+"?action="+action, body)
}

func TestNICRename(t *testing.T) {
	env, host, fw := nicRenameEnv(t)
	applied := len(host.applied)

	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "ens18", "name": "ens19"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("a kernel-style name: %d %s", rec.Code, rec.Body)
	}
	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "nosuch", "name": "wan"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("no such interface: %d %s", rec.Code, rec.Body)
	}
	// Uncommitted changes first refuse it.
	env.post("instance=main/firewall/rules/rule", map[string]any{"chain": "input", "action": "drop"})
	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "ens18", "name": "wan"}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "uncommitted") {
		t.Fatalf("with uncommitted changes: %d %s", rec.Code, rec.Body)
	}
	env.commit()
	applied = len(host.applied)

	// A zone of the name: refused before any host's name is set.
	env.post("instance=main/interface-zone", map[string]any{"name": "wan"})
	env.commit()
	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "ens18", "name": "wan"}); rec.Code != http.StatusBadRequest || len(host.names) != 0 {
		t.Fatalf("a zone's name: %d %s, names %v", rec.Code, rec.Body, host.names)
	}
	env.mustCfg("DELETE", "instance=main/interface-zone=wan", nil)
	env.commit()
	// Settings' confirm timeout doesn't hold the rename's commit pending.
	if rec := env.do("PUT", "/api/settings", map[string]any{"confirm_timeout": 120}); rec.Code != http.StatusOK {
		t.Fatalf("settings: %d %s", rec.Code, rec.Body)
	}
	env.commit()
	if rec := env.do("POST", "/api/deploy/confirm", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Body)
	}
	applied = len(host.applied)
	rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "ens18", "name": "wan"})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if host.names[wanMAC] != "wan" {
		t.Errorf("the agent's names: %v", host.names)
	}
	// The candidate has the rename, references too.
	if env.node("interface=wan") == nil || env.node("interface=ens18") != nil {
		t.Fatal("the candidate's interface is not renamed")
	}
	var rules []map[string]any
	env.read("candidate", "firewall/rules/rule", &rules)
	if !slices.ContainsFunc(rules, func(r map[string]any) bool {
		l, _ := r["in-interfaces"].([]any)
		return len(l) == 1 && l[0] == "wan"
	}) {
		t.Errorf("the rule's interface is not renamed: %v", rules)
	}

	// Frozen: edits, commits and a revert are refused; the firewalls'
	// list is not.
	if rec := env.cfg("POST", "instance=main/firewall/rules/rule", map[string]any{"chain": "input", "action": "drop"}); rec.Code != http.StatusConflict {
		t.Errorf("an edit while frozen: %d %s", rec.Code, rec.Body)
	}
	if rec := env.do("POST", "/api/deploy/apply", map[string]any{}); rec.Code != http.StatusConflict {
		t.Errorf("a commit while frozen: %d %s", rec.Code, rec.Body)
	}
	if rec := env.do("POST", "/api/deploy/revert", nil); rec.Code < 400 {
		t.Errorf("a revert while frozen: %d %s", rec.Code, rec.Body)
	}
	if rec := env.cfg("PATCH", "system/firewall="+fw, map[string]any{"description": "the firewall"}); rec.Code >= 300 {
		t.Errorf("the firewalls' list while frozen: %d %s", rec.Code, rec.Body)
	}

	// Extended with another NIC before the reboot: one pending rename.
	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "ens19", "name": "lan"}); rec.Code != http.StatusOK {
		t.Fatalf("extend: %d %s", rec.Code, rec.Body)
	}
	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "wan", "name": "outside"}); rec.Code != http.StatusBadRequest {
		t.Errorf("a NIC renamed twice: %d %s", rec.Code, rec.Body)
	}

	var st struct {
		Pending bool
		NICs    []struct{ Interface, Name string }
		Hosts   []struct {
			Name              string
			Rebooted, Renamed bool
		}
	}
	if rec := env.nicAction(fw, "nic-rename-status", nil); json.Unmarshal(rec.Body.Bytes(), &st) != nil || !st.Pending || len(st.NICs) != 2 || len(st.Hosts) != 1 || st.Hosts[0].Renamed {
		t.Fatalf("status: %s", rec.Body)
	}

	// Not rebooted: nothing is committed.
	env.srv.nicRenameStep(context.Background())
	if len(host.applied) != applied {
		t.Fatal("committed before the reboot")
	}
	host.reboot()
	if rec := env.nicAction(fw, "cancel-nic-rename", map[string]any{}); rec.Code != http.StatusConflict {
		t.Errorf("cancel after the reboot: %d %s", rec.Code, rec.Body)
	}
	env.srv.nicRenameStep(context.Background())
	if len(host.applied) != applied+1 {
		t.Fatalf("not committed after the reboot: %d applies", len(host.applied))
	}
	doc := host.last()
	for _, n := range []string{"wan", "lan"} {
		if !slices.ContainsFunc(doc.Instances[0].Interfaces, func(i fwconfig.Interface) bool { return i.Name == n }) {
			t.Errorf("the committed document has no %s", n)
		}
	}
	if r, _ := env.srv.rec.NICRename(); r != nil {
		t.Errorf("still pending: %+v", r)
	}
	// Thawed.
	env.post("instance=main/firewall/rules/rule", map[string]any{"chain": "input", "action": "drop"})
}

func TestNICRenameCancel(t *testing.T) {
	env, host, fw := nicRenameEnv(t)
	host.names[wanMAC] = "outside" // named at install
	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "ens18", "name": "wan"}); rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if rec := env.nicAction(fw, "cancel-nic-rename", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body)
	}
	if host.names[wanMAC] != "outside" {
		t.Errorf("the name at boot is not given back: %v", host.names)
	}
	if env.node("interface=ens18") == nil || env.node("interface=wan") != nil {
		t.Error("the configuration's rename is not reverted")
	}
	if r, _ := env.srv.rec.NICRename(); r != nil {
		t.Errorf("still pending: %+v", r)
	}
	if rec := env.nicAction(fw, "cancel-nic-rename", map[string]any{}); rec.Code != http.StatusConflict {
		t.Errorf("a second cancel: %d %s", rec.Code, rec.Body)
	}
}

// In a cluster each host's NIC is renamed, the secondary's by its own
// kernel name; the commit waits for both hosts.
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

	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "ens18", "name": "wan"}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no NIC named ens18") {
		t.Fatalf("without the secondary's device: %d %s", rec.Code, rec.Body)
	}
	if rec := env.nicAction(env.firewall(pair).Name, "rename-nic", map[string]any{"interface": "ens18", "name": "wan", "secondary-device": "enp1s0"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("on the secondary: %d %s", rec.Code, rec.Body)
	}
	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "ens18", "name": "wan", "secondary-device": "enp1s0"}); rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if prim.names[wanMAC] != "wan" || sec.names["bc:24:11:00:01:01"] != "wan" {
		t.Fatalf("names: %v / %v", prim.names, sec.names)
	}
	applied := len(prim.applied)
	prim.reboot()
	env.srv.nicRenameStep(context.Background())
	if len(prim.applied) != applied {
		t.Fatal("committed with the secondary not rebooted")
	}
	sec.reboot()
	env.srv.nicRenameStep(context.Background())
	if len(prim.applied) != applied+1 || len(sec.applied) == 0 {
		t.Fatalf("not committed to both: %d, %d", len(prim.applied)-applied, len(sec.applied))
	}
	if r, _ := env.srv.rec.NICRename(); r != nil {
		t.Errorf("still pending: %+v", r)
	}
}

// A host that rebooted without the new names (its .link file matched
// nothing): the rename is still cancelled.
func TestNICRenameCancelAfterFailedBoot(t *testing.T) {
	env, host, fw := nicRenameEnv(t)
	if rec := env.nicAction(fw, "rename-nic", map[string]any{"interface": "ens18", "name": "wan"}); rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	host.mu.Lock()
	host.boot = time.Now()
	host.mu.Unlock()
	if rec := env.nicAction(fw, "cancel-nic-rename", map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body)
	}
	if env.node("interface=ens18") == nil {
		t.Error("not reverted")
	}
}
