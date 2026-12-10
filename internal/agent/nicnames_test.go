// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/fwconfig"
	"github.com/abundo/portitor/internal/render"
)

func TestSetNICName(t *testing.T) {
	names, err := SetNICName(nil, "BC:24:11:00:00:01", "wan")
	if err != nil || len(names) != 1 || names[0] != (fwconfig.NICName{MAC: "bc:24:11:00:00:01", Name: "wan"}) {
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

func TestRenameNICAPI(t *testing.T) {
	a, h := testAgent(t)
	rec := call(t, h, http.MethodPost, "/v1/nics/rename", testToken, agentapi.NICRenameRequest{MAC: "bc:24:11:00:00:01", Name: "wan"})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, h, http.MethodPost, "/v1/nics/rename", testToken, agentapi.NICRenameRequest{MAC: "bc:24:11:00:00:02", Name: "eth0"}); rec.Code != http.StatusBadRequest {
		t.Errorf("a kernel-style name: %d", rec.Code)
	}
	rec = call(t, h, http.MethodGet, "/v1/nics/names", testToken, nil)
	var got agentapi.NICNamesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Names) != 1 || got.Names[0].Name != "wan" {
		t.Fatalf("names: %s", rec.Body)
	}
	// The next render has the .link file.
	opt := a.renderOptions()
	if len(opt.NICNames) != 1 {
		t.Fatalf("render options: %v", opt.NICNames)
	}
}

// Outside a dry run the .link files are written, and ours no longer named
// are removed.
func TestWriteNICNames(t *testing.T) {
	a, _ := testAgent(t)
	a.cfg.DryRun = false
	a.run = &DryRunner{Log: a.log}
	dir := a.cfg.Paths.LinkDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, render.NICLinkPrefix+"mine.link")
	if err := os.WriteFile(other, []byte("# someone else's\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RenameNIC(context.Background(), "bc:24:11:00:00:01", "wan"); err != nil {
		t.Fatal(err)
	}
	wan := render.NICLinkPath(dir, "wan")
	if _, err := os.Stat(wan); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RenameNIC(context.Background(), "bc:24:11:00:00:01", "internet"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(wan); !os.IsNotExist(err) {
		t.Error("the old name's file stays")
	}
	if _, err := os.Stat(render.NICLinkPath(dir, "internet")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("a file not ours was removed")
	}
}
