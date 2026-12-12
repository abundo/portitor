// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

func TestSetNICName(t *testing.T) {
	names, err := SetNICName(nil, "BC:24:11:00:00:01", "wan")
	if err != nil || len(names) != 1 || names[0].MAC != "bc:24:11:00:00:01" || names[0].Name != "wan" {
		t.Fatalf("got %v, %v", names, err)
	}
	if _, err := SetNICName(names, "bc:24:11:00:00:02", "wan"); err == nil {
		t.Error("a name given twice")
	}
	if _, err := SetNICName(names, "bc:24:11:00:00:02", "ens19"); err == nil {
		t.Error("a kernel-style name")
	}
	names, err = SetNICName(names, "bc:24:11:00:00:01", "internet")
	if err != nil || len(names) != 1 || names[0].Name != "internet" {
		t.Errorf("renamed again: %v, %v", names, err)
	}
	names, err = SetNICName(names, "bc:24:11:00:00:01", "")
	if err != nil || len(names) != 0 {
		t.Errorf("taken away: %v, %v", names, err)
	}
}

func TestAllowNICName(t *testing.T) {
	names, err := AllowNICName(nil, "BC:24:11:00:00:01", "ens18", "wan")
	if err != nil || len(names) != 1 || names[0].Name != "" || !slices.Equal(names[0].Names, []string{"ens18", "wan"}) {
		t.Fatalf("got %v, %v", names, err)
	}
	if _, err := AllowNICName(names, "bc:24:11:00:00:02", "ens19", "wan"); err == nil {
		t.Error("another NIC's name")
	}
	if _, err := AllowNICName(names, "bc:24:11:00:00:02", "ens19", "eth3"); err == nil {
		t.Error("a kernel-style name")
	}
	names, err = AllowNICName(names, "bc:24:11:00:00:01", "wan", "outside")
	if err != nil || len(names) != 1 || !slices.Equal(names[0].Names, []string{"ens18", "wan", "outside"}) {
		t.Errorf("again: %v, %v", names, err)
	}
}

func nicDoc(names ...string) *fwconfig.Document {
	in := fwconfig.Instance{Name: "main", Default: true}
	for _, n := range names {
		in.Interfaces = append(in.Interfaces, fwconfig.Interface{Name: n, Kind: fwconfig.KindPhysical})
	}
	return &fwconfig.Document{Instances: []fwconfig.Instance{in}}
}

// The document's name becomes the NIC's; a rollback's document names the
// one before again.
func TestFollowNICNames(t *testing.T) {
	names, _ := AllowNICName(nil, "bc:24:11:00:00:01", "ens18", "wan")
	got := FollowNICNames(names, nicDoc("ens18", "ens19"))
	if got[0].Name != "ens18" {
		t.Errorf("before the commit: %+v", got)
	}
	got = FollowNICNames(got, nicDoc("wan", "ens19"))
	if got[0].Name != "wan" || !got[0].Has("ens18") {
		t.Errorf("the commit: %+v", got)
	}
	got = FollowNICNames(got, nicDoc("ens18"))
	if got[0].Name != "ens18" || !got[0].Has("wan") {
		t.Errorf("the rollback: %+v", got)
	}
	if got = FollowNICNames(got, nicDoc("lan")); got[0].Name != "ens18" {
		t.Errorf("a document naming none of them: %+v", got)
	}
}

func TestPlanNICRenames(t *testing.T) {
	names := []fwconfig.NICName{{MAC: "bc:24:11:00:00:01", Name: "wan"}, {MAC: "bc:24:11:00:00:02", Name: "lan"}, {MAC: "bc:24:11:00:00:03", Name: "dmz"}}
	links := map[string]ipLink{
		// A cluster's shared address: known by the permanent one.
		"ens18": {Ifname: "ens18", Address: "02:00:00:00:00:99", PermAddr: "bc:24:11:00:00:01", Flags: []string{"UP"}},
		"ens19": {Ifname: "ens19", Address: "bc:24:11:00:00:02"},
		"lan":   {Ifname: "lan", Address: "bc:24:11:00:00:09"},
		"dmz":   {Ifname: "dmz", Address: "bc:24:11:00:00:03"},
		"ens21": {Ifname: "ens21", Address: "bc:24:11:00:00:04"},
	}
	var got []string
	for _, c := range planNICRenames("fw-a", links, names) {
		got = append(got, c.Netns+" "+strings.Join(c.Args, " "))
	}
	want := []string{
		"fw-a link set dev ens18 down",
		"fw-a link set dev ens18 name wan",
		"fw-a link set dev wan up",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRenameNICAPI(t *testing.T) {
	a, h := testAgent(t)
	rec := call(t, h, http.MethodPost, "/v1/nics/rename", testToken, agentapi.NICRenameRequest{MAC: "bc:24:11:00:00:01", From: "ens18", Name: "wan"})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, h, http.MethodPost, "/v1/nics/rename", testToken, agentapi.NICRenameRequest{MAC: "bc:24:11:00:00:02", Name: "eth0"}); rec.Code != http.StatusBadRequest {
		t.Errorf("a kernel-style name: %d", rec.Code)
	}
	rec = call(t, h, http.MethodGet, "/v1/nics/names", testToken, nil)
	var got agentapi.NICNamesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Names) != 1 || !got.Names[0].Has("wan") {
		t.Fatalf("names: %s", rec.Body)
	}
	// Nothing to render until a document names it so.
	if opt := a.renderOptions(nicDoc("ens18")); opt.NICNames[0].Name != "ens18" {
		t.Fatalf("before: %+v", opt.NICNames)
	}
	if opt := a.renderOptions(nicDoc("wan")); opt.NICNames[0].Name != "wan" {
		t.Fatalf("after: %+v", opt.NICNames)
	}
}

// Ours no longer named are removed, someone else's kept.
func TestRemoveStaleLinks(t *testing.T) {
	a, _ := testAgent(t)
	a.cfg.DryRun = false
	dir := a.cfg.Paths.LinkDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, render.NICLinkPrefix+"mine.link")
	ours := render.NICLinkPath(dir, "wan")
	keep := render.NICLinkPath(dir, "lan")
	os.WriteFile(other, []byte("# someone else's\n"), 0o644)
	os.WriteFile(ours, []byte(render.NICLinkFile(fwconfig.NICName{MAC: "bc:24:11:00:00:01", Name: "wan"})), 0o644)
	os.WriteFile(keep, []byte(render.NICLinkFile(fwconfig.NICName{MAC: "bc:24:11:00:00:02", Name: "lan"})), 0o644)
	if got := a.removeStaleLinks(map[string]bool{keep: true}); !slices.Equal(got, []string{ours}) {
		t.Errorf("removed %v", got)
	}
	for _, p := range []string{other, keep} {
		if _, err := os.Stat(p); err != nil {
			t.Error(err)
		}
	}
}
