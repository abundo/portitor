// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"os"
	"testing"

	"github.com/abundo/portitor/internal/dnsblocklist"
	"github.com/abundo/portitor/internal/fwconfig"
)

func TestMACVendors(t *testing.T) {
	dir := t.TempDir()
	m := newMACVendors(dir)
	defer m.Stop()
	calls := 0
	body := "00:00:0C\tCisco\tCisco Systems, Inc\n"
	m.fetch = func(_ context.Context, _ string, cond dnsblocklist.Validator, tmpDir string) (*os.File, dnsblocklist.Validator, error) {
		calls++
		if cond.ETag == "x" {
			return nil, cond, nil
		}
		f, err := os.CreateTemp(tmpDir, "dl-")
		if err != nil {
			return nil, dnsblocklist.Validator{}, err
		}
		f.WriteString(body)
		return f, dnsblocklist.Validator{ETag: "x"}, nil
	}
	if m.Lookup("00:00:0c:01:02:03") != "" {
		t.Fatal("vendor before a download")
	}
	// No task: nothing downloaded on apply.
	m.reconcile(nil)
	m.wg.Wait()
	if calls != 0 {
		t.Fatal("downloaded without a task")
	}
	m.reconcile([]fwconfig.Task{{Name: "v", Schedule: "@weekly", Kind: fwconfig.TaskMACVendors}})
	m.wg.Wait()
	if got := m.Lookup("00:00:0c:01:02:03"); got != "Cisco Systems, Inc" {
		t.Fatalf("Lookup = %q", got)
	}
	// Not modified keeps the table.
	if err := m.Refresh(context.Background()); err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
	// A new agent reads the kept file.
	m2 := newMACVendors(dir)
	if got := m2.Lookup("00:00:0c:01:02:03"); got != "Cisco Systems, Inc" {
		t.Fatalf("kept file: %q", got)
	}
	// A bad download leaves the table alone.
	m2.meta.Validator = dnsblocklist.Validator{}
	body = "<html></html>"
	m2.fetch = m.fetch
	if err := m2.Refresh(context.Background()); err == nil {
		t.Fatal("no error for a bad file")
	}
	if m2.Lookup("00:00:0c:01:02:03") == "" {
		t.Fatal("bad download replaced the table")
	}
}
