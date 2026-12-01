// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/models"
)

func TestConfigAPI(t *testing.T) {
	env := newEnv(t)
	env.srv.newAgent = func(*models.Firewall) (agentAPI, error) { return &neighboursAgent{}, nil }
	env.host("main")
	env.firstFirewall()
	want := func(rec interface {
		Result() *http.Response
	}, code int, what string) {
		t.Helper()
		if got := rec.Result().StatusCode; got != code {
			t.Fatalf("%s: %d, want %d", what, got, code)
		}
	}

	// The schema.
	rec := env.do("GET", "/api/schema", nil)
	want(rec, http.StatusOK, "schema")
	var sch struct {
		Name     string `json:"name"`
		Children []struct {
			Name string   `json:"name"`
			Kind string   `json:"kind"`
			Keys []string `json:"keys"`
		} `json:"children"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sch)
	found := false
	for _, c := range sch.Children {
		if c.Name == "virtual-firewall" && c.Kind == "list" && len(c.Keys) == 1 && c.Keys[0] == "name" {
			found = true
		}
	}
	if !found {
		t.Fatalf("schema has no virtual-firewall list: %s", rec.Body.String()[:200])
	}

	// A virtual firewall with an interface and a rule, made through the tree.
	rec = env.do("POST", "/api/config/candidate/virtual-firewall", map[string]any{"name": "lab"})
	want(rec, http.StatusCreated, "create lab")
	want(env.do("POST", "/api/config/candidate/virtual-firewall", map[string]any{"name": "lab"}), http.StatusBadRequest, "create lab twice")
	want(env.do("PUT", "/api/config/candidate/instance=lab/interface=eth1", map[string]any{
		"type": "physical", "enabled": true, "addresses": []string{"10.1.0.1/24"}}), http.StatusOK, "put eth1")
	want(env.do("PATCH", "/api/config/candidate/instance=lab/interface=eth1", map[string]any{"mtu": 1400}), http.StatusOK, "patch mtu")
	want(env.do("PATCH", "/api/config/candidate/instance=lab/interface=eth1", map[string]any{"mtu": "big"}), http.StatusBadRequest, "patch a bad mtu")

	rec = env.do("GET", "/api/config/candidate/instance=lab/interface=eth1", nil)
	want(rec, http.StatusOK, "get eth1")
	if body := rec.Body.String(); !strings.Contains(body, `"mtu":1400`) || strings.Contains(body, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=") {
		t.Errorf("eth1: %s", body)
	}
	rec = env.do("GET", "/api/config/candidate/instance=lab/interface=eth1/mtu", nil)
	if rec.Body.String() != "1400" {
		t.Errorf("mtu: %s", rec.Body)
	}
	env.mustIfaceVPN("lab", "wg1", map[string]any{"type": "wireguard"}, map[string]any{})
	want(env.do("GET", "/api/config/candidate/instance=lab/vpn/wireguard=wg1/private-key", nil), http.StatusNotFound, "a secret")
	want(env.do("GET", "/api/config/candidate/instance=lab/interface=eth9", nil), http.StatusNotFound, "a missing entry")
	want(env.do("GET", "/api/config/candidate/instance=lab/colour", nil), http.StatusBadRequest, "an unknown name")
	rec = env.do("GET", "/api/config/candidate/instance=lab/interface", nil)
	if !strings.HasPrefix(rec.Body.String(), `[{"name":"eth1"`) {
		t.Errorf("interfaces: %s", rec.Body)
	}

	// A replace; a rename follows into the rules.
	want(env.do("PUT", "/api/config/candidate/instance=lab/interface=eth1", map[string]any{"type": "physical", "enabled": true, "addresses": []string{"10.1.0.1/24"}}), http.StatusOK, "replace eth1")
	want(env.do("POST", "/api/config/candidate/instance=lab/firewall/rules/rule", map[string]any{"id": 900, "chain": "input", "action": "accept", "in-interfaces": []string{"eth1"}}), http.StatusCreated, "rule 900")
	want(env.do("POST", "/api/config/candidate/instance=lab/firewall/rules/rule", map[string]any{"id": 901, "chain": "input", "action": "drop"}), http.StatusCreated, "rule 901")
	// A new rule without an id gets one never used before.
	want(env.do("POST", "/api/config/candidate/instance=lab/firewall/rules/rule", map[string]any{"chain": "input", "action": "drop"}), http.StatusCreated, "a rule without an id")
	rec = env.do("GET", "/api/config/candidate/instance=lab/firewall/rules/rule=902", nil)
	want(rec, http.StatusOK, "rule 902")
	want(env.do("DELETE", "/api/config/candidate/instance=lab/firewall/rules/rule=902", nil), http.StatusNoContent, "delete 902")
	want(env.do("POST", "/api/config/candidate/instance=lab/firewall/rules/rule", map[string]any{"chain": "input", "action": "drop"}), http.StatusCreated, "another rule")
	want(env.do("GET", "/api/config/candidate/instance=lab/firewall/rules/rule=903", nil), http.StatusOK, "rule 903, not 902 again")
	want(env.do("DELETE", "/api/config/candidate/instance=lab/firewall/rules/rule=903", nil), http.StatusNoContent, "delete 903")
	want(env.do("POST", "/api/config/candidate/instance=lab/interface=eth1?action=rename", map[string]any{"keys": []string{"lan"}}), http.StatusOK, "rename")
	rec = env.do("GET", "/api/config/candidate/instance=lab/firewall/rules/rule=900/in-interfaces", nil)
	if rec.Body.String() != `["lan"]` {
		t.Errorf("the rule after the rename: %s", rec.Body)
	}
	want(env.do("POST", "/api/config/candidate/instance=lab/firewall/rules/rule=901?action=move", map[string]any{"where": "first"}), http.StatusOK, "move")
	rec = env.do("GET", "/api/config/candidate/instance=lab/firewall/rules/rule", nil)
	if i, j := strings.Index(rec.Body.String(), `"id":901`), strings.Index(rec.Body.String(), `"id":900`); i < 0 || j < i {
		t.Errorf("rules after the move: %s", rec.Body)
	}
	want(env.do("POST", "/api/config/candidate/instance=lab/firewall/rules/rule=901?action=spin", map[string]any{}), http.StatusBadRequest, "an unknown action")
	want(env.do("DELETE", "/api/config/candidate/instance=lab/firewall/rules/rule=901", nil), http.StatusNoContent, "delete 901")
	want(env.do("DELETE", "/api/config/candidate/instance=lab/firewall/rules/rule=901", nil), http.StatusBadRequest, "delete 901 twice")
	want(env.do("PUT", "/api/config/running/instance=lab/description", "x"), http.StatusMethodNotAllowed, "a change of running")
	want(env.do("PATCH", "/api/config/candidate/instance=lab/state", map[string]any{}), http.StatusBadRequest, "a change of state")

	// A save the commit would refuse is refused, with the reason.
	rec = env.do("PUT", "/api/config/candidate/instance=lab/interface=vl9", map[string]any{"type": "vlan", "enabled": true, "vlan-id": 9, "parent": "nope"})
	want(rec, http.StatusBadRequest, "a VLAN of no parent")
	if !strings.Contains(rec.Body.String(), "vl9") {
		t.Errorf("no reason: %s", rec.Body)
	}

	// Actions: new keys, a peer's client config, the next free address.
	want(env.ifaceVPN("lab", "wg0", map[string]any{"type": "wireguard", "enabled": true, "addresses": []string{"10.99.0.1/24"}}, map[string]any{"listen-port": 51820}), http.StatusOK, "wg0")
	wgPath := "/api/config/candidate/instance=lab/vpn/wireguard=wg0"
	before := env.do("GET", wgPath+"/public-key", nil).Body.String()
	want(env.do("POST", wgPath+"?action=rekey", map[string]any{}), http.StatusOK, "rekey")
	if after := env.do("GET", wgPath+"/public-key", nil).Body.String(); after == before || len(after) < 40 {
		t.Errorf("the public key %s, then %s", before, after)
	}
	rec = env.do("POST", wgPath+"/peer", map[string]any{"name": "phone", "allowed-ips": []string{"10.99.0.2/32"}})
	want(rec, http.StatusCreated, "a peer")
	rec = env.do("GET", wgPath+"/peer=phone?action=client-config", nil)
	want(rec, http.StatusOK, "client config")
	if !strings.Contains(rec.Body.String(), "PrivateKey") || !strings.Contains(rec.Body.String(), "10.99.0.2/32") {
		t.Errorf("client config: %s", rec.Body)
	}
	want(env.do("GET", "/api/config/candidate/instance=lab/interface=wg0?action=spin", nil), http.StatusBadRequest, "an unknown view")
	want(env.do("DELETE", "/api/config/candidate/instance=lab/interface=wg0", nil), http.StatusNoContent, "delete wg0")

	// Changes, a commit, running.
	rec = env.do("GET", "/api/config/changes", nil)
	if !strings.Contains(rec.Body.String(), `"changed":true`) || !strings.Contains(rec.Body.String(), "lab") {
		t.Errorf("changes: %s", rec.Body)
	}
	want(env.do("POST", "/api/deploy/apply", map[string]any{}), http.StatusOK, "commit")
	rec = env.do("GET", "/api/config/running/instance=lab/interface=lan/addresses", nil)
	if rec.Body.String() != `["10.1.0.1/24"]` {
		t.Errorf("running: %s", rec.Body)
	}
	if rec := env.do("GET", "/api/config/changes", nil); !strings.Contains(rec.Body.String(), `"changed":false`) {
		t.Errorf("changes after the commit: %s", rec.Body)
	}

	// An admin of lab changes lab, not the host; a
	// global viewer changes nothing; someone with no role sees no lab.
	tina := env.create("/api/users", map[string]string{"username": "tina", "password": "a long password", "role": "none"})
	env.create("/api/users", map[string]string{"username": "vic", "password": "a long password", "role": "viewer"})
	env.create("/api/users", map[string]string{"username": "nobody", "password": "a long password", "role": "none"})
	r := env.roles()["vf-lab"]
	want(env.do("PUT", "/api/roles/"+itoa(r.ID), map[string]any{"members": []map[string]any{{"user_id": tina, "level": "admin"}}}), http.StatusOK, "role")

	env.login("tina", "a long password")
	want(env.do("PATCH", "/api/config/candidate/instance=lab/interface=lan", map[string]any{"description": "tina's"}), http.StatusOK, "tina changes lab")
	want(env.do("PATCH", "/api/config/candidate/instance=lab", map[string]any{"firewall": map[string]any{"nat64": map[string]any{"enabled": true}}}), http.StatusOK, "tina changes lab's firewall")
	want(env.do("PUT", "/api/config/candidate/instance=lab/interface=eth5", map[string]any{"type": "physical"}), http.StatusBadRequest, "tina adds a NIC")
	want(env.do("DELETE", "/api/config/candidate/instance=lab/interface=lan", nil), http.StatusBadRequest, "tina removes a NIC")
	want(env.do("POST", "/api/config/candidate/instance=lab/interface=lan?action=rename", map[string]any{"keys": []string{"lan9"}}), http.StatusBadRequest, "tina renames a NIC")
	want(env.do("PUT", "/api/config/candidate/instance=lab/interface=lo5", map[string]any{"type": "loopback", "addresses": []string{"10.5.0.1/32"}}), http.StatusOK, "tina adds a loopback")
	want(env.do("PATCH", "/api/config/candidate/instance=main", map[string]any{"description": "x"}), http.StatusForbidden, "tina changes the host")
	want(env.do("GET", "/api/config/candidate/instance=main", nil), http.StatusNotFound, "tina reads the host")
	rec = env.do("GET", "/api/config/candidate/instance", nil)
	if strings.Contains(rec.Body.String(), `"name":"main"`) || !strings.Contains(rec.Body.String(), `"name":"lab"`) {
		t.Errorf("tina's instances: %s", rec.Body)
	}
	want(env.do("POST", "/api/config/discard", nil), http.StatusForbidden, "tina discards")

	env.login("vic", "a long password")
	want(env.do("GET", "/api/config/candidate/instance=main", nil), http.StatusOK, "vic reads")
	want(env.do("PATCH", "/api/config/candidate/instance=lab", map[string]any{"description": "x"}), http.StatusForbidden, "vic writes")

	env.login("nobody", "a long password")
	want(env.do("GET", "/api/config/candidate/instance=lab", nil), http.StatusNotFound, "nobody reads lab")

	env.login("admin", "correct horse battery")
	want(env.do("POST", "/api/config/discard", nil), http.StatusNoContent, "discard")
	rec = env.do("GET", "/api/config/candidate/instance=lab/interface=lan/description", nil)
	want(rec, http.StatusNotFound, "tina's change after the discard")
}

// What the GUI's pages count on: a set secret is marked, a replace
// without it keeps it and null removes it; a PATCH of a virtual firewall
// merges into its interfaces' entries.
func TestConfigAPISecretsAndMerge(t *testing.T) {
	env := newEnv(t)
	env.host("main")
	user := "instance=main/snmp/user=nms"
	env.put(user, map[string]any{"enabled": true, "auth-protocol": "SHA-256", "auth-password": "secret-pass-1", "priv-protocol": "AES", "priv-password": "secret-pass-2"})
	rec := env.mustCfg("GET", user, nil)
	if !strings.Contains(rec.Body.String(), `"@auth-password":{"portitor:set":true}`) || strings.Contains(rec.Body.String(), "secret-pass-1") {
		t.Fatalf("user: %s", rec.Body)
	}
	var back map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &back)
	back["description"] = "the NMS"
	env.put(user, back)
	if env.node(user).Leaf("auth-password") != "secret-pass-1" {
		t.Error("a PUT of what was read lost the password")
	}
	env.put(user, map[string]any{"enabled": true, "auth-protocol": "SHA-256", "priv-password": nil})
	if n := env.node(user); n.Leaf("priv-password") != "" || n.Leaf("auth-password") != "secret-pass-1" {
		t.Errorf("null: priv %q, auth %q", n.Leaf("priv-password"), n.Leaf("auth-password"))
	}

	env.put("instance=main/interface=eth1", map[string]any{"type": "physical", "enabled": true, "addresses": []string{"10.1.0.1/24"}, "mtu": 1400})
	env.patch("instance=main", map[string]any{"snmp": map[string]any{"enabled": true}, "interface": []any{map[string]any{"name": "eth1", "snmp-serve": true}}})
	eth1 := env.node("instance=main/interface=eth1")
	if !on(eth1, "snmp-serve") || eth1.Leaf("mtu") != "1400" || env.node("instance=main").LeafAt("snmp/enabled") != "true" {
		t.Errorf("merged: snmp-serve %q mtu %q", eth1.Leaf("snmp-serve"), eth1.Leaf("mtu"))
	}
	// with-defaults=report-all fills in the defaults of unset leaves.
	env.put("instance=main/dns-server/soa-template=soa-1", map[string]any{"mname": "ns1.example.com", "rname": "hostmaster.example.com"})
	if rec := env.mustCfg("GET", "instance=main/dns-server/soa-template=soa-1?with-defaults=report-all", nil); !strings.Contains(rec.Body.String(), `"refresh":"86400"`) {
		t.Errorf("with defaults: %s", rec.Body)
	}
	if rec := env.mustCfg("GET", "instance=main/dns-server/soa-template=soa-1", nil); strings.Contains(rec.Body.String(), "refresh") {
		t.Errorf("without: %s", rec.Body)
	}
	// ?shallow leaves out what is nested.
	if rec := env.mustCfg("GET", "?shallow", nil); strings.Contains(rec.Body.String(), "eth1") || !strings.Contains(rec.Body.String(), `"portitor:snmp":{"enabled":true}`) {
		t.Errorf("shallow: %s", rec.Body)
	}
	// A PUT of a whole list replaces its entries.
	env.put("instance=main/ntp/server", []any{map[string]any{"address": "a.example"}, map[string]any{"address": "b.example"}})
	env.put("instance=main/ntp/server", []any{map[string]any{"address": "b.example", "iburst": true}})
	if es := env.node("instance=main").ListAt("ntp/server"); len(es) != 1 || es[0].Leaf("address") != "b.example" {
		t.Errorf("ntp servers: %d", len(es))
	}
}

// An interface moves to another virtual firewall, unless what refers to
// it in the old one would be left without it.
func TestMoveInterface(t *testing.T) {
	env := newEnv(t)
	env.host("main")
	env.vf("left")
	env.vf("right")
	env.put("instance=left/interface=eth5", map[string]any{"type": "physical", "enabled": true, "addresses": []string{"10.5.0.1/24"}})
	env.mustCfg("POST", "instance=left/interface=eth5?action=move-to", map[string]any{"instance": "right"})
	if env.node("instance=left/interface=eth5") != nil || env.node("instance=right/interface=eth5") == nil {
		t.Fatal("not moved")
	}
	env.post("instance=right/firewall/rules/rule", map[string]any{"chain": "input", "action": "accept", "enabled": true, "in-interfaces": []string{"eth5"}})
	if rec := env.cfg("POST", "instance=right/interface=eth5?action=move-to", map[string]any{"instance": "left"}); rec.Code < 400 || env.node("instance=right/interface=eth5") == nil {
		t.Errorf("moved from under a rule: %d %s", rec.Code, rec.Body)
	}
}

// A PUT of a list keyed by an id numbers the entries that come without.
func TestPutListAssignsIDs(t *testing.T) {
	env := newEnv(t)
	env.host("main")
	env.put("instance=main/dns-server/zone=home.arpa", map[string]any{})
	env.post("instance=main/dns-server/zone=home.arpa/record", map[string]any{"name": "nas", "type": "A", "value": "192.168.1.10"})
	recs := func() []*datastore.Node { return env.node("instance=main/dns-server/zone=home.arpa").Lists["record"] }
	kept := recs()[0].Leaf("id")
	env.put("instance=main/dns-server/zone=home.arpa/record", []any{
		map[string]any{"id": kept, "name": "nas", "type": "A", "value": "192.168.1.11"},
		map[string]any{"name": "printer", "type": "A", "value": "192.168.1.20"},
		map[string]any{"name": "tv", "type": "A", "value": "192.168.1.21"},
	})
	rs := recs()
	if len(rs) != 3 || rs[0].Leaf("id") != kept || rs[0].Leaf("value") != "192.168.1.11" || rs[1].Leaf("id") == rs[2].Leaf("id") || rs[1].Leaf("id") == kept {
		for _, r := range rs {
			t.Logf("%v", r.Leaves)
		}
		t.Error("records not numbered")
	}
}

// Records are checked under their $DOMAIN, and normalized.
func TestRecordChecks(t *testing.T) {
	env := newEnv(t)
	env.host("main")
	env.put("instance=main/dns-server/zone=home.arpa", map[string]any{})
	if rec := env.cfg("PUT", "instance=main/dns-server/zone=home.arpa/record", []any{map[string]any{"name": "nas", "type": "a", "value": "not-an-address"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad A record: %d %s", rec.Code, rec.Body)
	}
	env.put("instance=main/dns-server/zone=home.arpa/record", []any{
		map[string]any{"name": "Lab.home.arpa.", "type": "$domain"},
		map[string]any{"name": " nas ", "type": "a", "value": "192.168.1.10", "mac": "AABB.CCDD.EEFF"},
	})
	rs := env.node("instance=main/dns-server/zone=home.arpa").Lists["record"]
	if rs[0].Leaf("name") != "lab" || rs[1].Leaf("type") != "A" || rs[1].Leaf("name") != "nas" || rs[1].Leaf("mac") != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("normalized: %v %v", rs[0].Leaves, rs[1].Leaves)
	}
}

// The console's set: a list by its name, plural or table, an entry by its
// key, leaves as strings.
func TestConsoleSet(t *testing.T) {
	env := newEnv(t)
	env.host("main")
	ctx := context.Background()
	for _, res := range []string{"interfaces", "interface"} {
		p, lists, err := env.srv.ConsoleSetPath(ctx, "", res, "eth3")
		if err != nil || p != "interface=eth3" || !lists["addresses"] {
			t.Fatalf("%s: %q %v", res, p, err)
		}
	}
	if p, _, err := env.srv.ConsoleSetPath(ctx, "", "objects", "nas"); err != nil || p != "objects/host=nas" {
		t.Errorf("objects: %q %v", p, err)
	}
	// Lists in the functional groups, by their names.
	if p, _, err := env.srv.ConsoleSetPath(ctx, "", "wireguard", "wg0"); err != nil || p != "vpn/wireguard=wg0" {
		t.Errorf("wireguard: %q %v", p, err)
	}
	if p, _, err := env.srv.ConsoleSetPath(ctx, "", "rules", "7"); err != nil || p != "firewall/rules/rule=7" {
		t.Errorf("rules: %q %v", p, err)
	}
	if _, _, err := env.srv.ConsoleSetPath(ctx, "nope", "interfaces", "eth3"); err == nil {
		t.Error("a VF that isn't there")
	}
	code, out := env.srv.ConsoleRequest(ctx, "PATCH", "/api/config/candidate/instance=main/interface=eth3",
		[]byte(`{"kind":"physical","enabled":"true","mtu":"1400","addresses":["10.3.0.1/24"]}`))
	if code != 200 || env.node("instance=main/interface=eth3").Leaf("mtu") != "1400" {
		t.Errorf("set: %d %s", code, out)
	}
}

// Until 1.2.0 the host may be named as the instance it was in 1.0.0: the
// API and the CLI take such a path, edit the top level, and warn.
func TestHostAsAnInstanceIsDeprecated(t *testing.T) {
	env, _ := consoleEnv(t, "")
	if err := env.srv.ensureDefaultInstance(); err != nil {
		t.Fatal(err)
	}
	host := env.instanceRow("").Name
	rec := env.cfg("PUT", "instance="+host+"/interface=eth7", map[string]any{"type": "physical", "enabled": true})
	if rec.Code/100 != 2 || !strings.Contains(rec.Header().Get("X-Portitor-Warnings")+rec.Body.String(), "top level") {
		t.Errorf("API: %d %s %q", rec.Code, rec.Body, rec.Header().Get("X-Portitor-Warnings"))
	}
	if env.node("interface=eth7") == nil {
		t.Error("the interface is not the host's")
	}
	cenv, err := env.srv.ConsoleCLI(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := cliScript(t, cenv, "configure\ninstance "+host+" interface eth8 kind physical\n")
	if !strings.Contains(out, "warning: instance "+host) || env.node("interface=eth8") == nil {
		t.Errorf("CLI: %s", out)
	}
}

// The host's own entry of 1.0.0, instance=<host>: a GET answers it in that
// shape, a PATCH with its members (its name and is-default too) changes the
// top level's, and a PUT, which would replace the whole configuration, is
// refused.
func TestTheHostsEntryAsAnInstance(t *testing.T) {
	env := newEnv(t)
	if err := env.srv.ensureDefaultInstance(); err != nil {
		t.Fatal(err)
	}
	env.vf("guest")
	env.put("interface=eth4", map[string]any{"type": "physical", "enabled": true})
	rec := env.mustCfg("GET", "instance=main", nil)
	if b := rec.Body.String(); !strings.Contains(b, `"name":"main"`) || !strings.Contains(b, "eth4") || strings.Contains(b, "guest") {
		t.Errorf("GET: %s", b)
	}
	if rec := env.cfg("PATCH", "instance=main", map[string]any{"name": "main", "is-default": true, "snmp": map[string]any{"location": "rack 3"}}); rec.Code/100 != 2 {
		t.Fatalf("PATCH: %d %s", rec.Code, rec.Body)
	}
	if got := env.node("").LeafAt("snmp/location"); got != "rack 3" {
		t.Errorf("snmp-location %q", got)
	}
	if rec := env.cfg("PUT", "instance=main", map[string]any{"name": "main", "description": "all gone?"}); rec.Code != http.StatusBadRequest {
		t.Errorf("PUT: %d %s", rec.Code, rec.Body)
	}
	if env.node("instance=guest") == nil || env.node("interface=eth4") == nil {
		t.Error("the configuration lost entries")
	}
	if rec := env.cfg("DELETE", "instance=main", nil); rec.Code < 400 {
		t.Errorf("DELETE: %d %s", rec.Code, rec.Body)
	}
}

// A rule's applications go through the API's checks, and the IDS page's
// PATCH of firewall/application keeps the rules.
func TestConfigAPIApplications(t *testing.T) {
	env := newEnv(t)
	env.host("main")
	env.put("firewall/rules/rule=7", map[string]any{"chain": "forward", "action": "accept", "enabled": true,
		"application": []string{"tls", "ssh"}, "on-unknown": "accept"})
	env.patch("", map[string]any{"firewall": map[string]any{"application": map[string]any{"fail-closed": true}}})
	if got := env.mustCfg("GET", "firewall/application", nil).Body.String(); !strings.Contains(got, `"fail-closed":true`) {
		t.Errorf("fail-closed not set: %s", got)
	}
	rule := env.node("firewall/rules/rule=7")
	if rule == nil || rule.Leaf("on-unknown") != "accept" {
		t.Fatalf("the PATCH lost the rule: %+v", rule)
	}
	// An application on a drop rule is refused by the build's validation.
	refused := func(rec interface{ Result() *http.Response }, what string) {
		t.Helper()
		if got := rec.Result().StatusCode; got < 400 {
			t.Errorf("%s: %d, want refused", what, got)
		}
	}
	rec := env.do("PUT", "/api/config/candidate/firewall/rules/rule=8", map[string]any{"chain": "forward", "action": "drop", "enabled": true,
		"application": []string{"tls"}})
	refused(rec, "applications on a drop rule")
	rec = env.do("PUT", "/api/config/candidate/firewall/rules/rule=9", map[string]any{"chain": "forward", "action": "accept", "enabled": true,
		"application": []string{"gopher"}})
	refused(rec, "an unknown application")
}
