// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
	"github.com/abundo/portitor/internal/render"
)

func TestPlanIntegrity(t *testing.T) {
	exp := map[string]expectedFile{
		"/a": {SHA256: sum([]byte("one\n")), Mode: 0o644, content: "one\n"},
		"/b": {SHA256: sum([]byte("two\n")), Mode: 0o600, Secret: true, content: "two\n"},
		"/c": {SHA256: sum([]byte("three\n")), Mode: 0o644, content: "three\n"},
		"/d": {SHA256: sum([]byte("four\n")), Mode: 0o644, content: "four\n"},
	}
	found := map[string]*diskFile{
		"/a": {SHA256: sum([]byte("one\n")), Mode: 0o644},
		"/b": {SHA256: sum([]byte("TWO\n")), Mode: 0o600},
		"/c": {SHA256: sum([]byte("three\n")), Mode: 0o666},
		// /d missing
	}
	got := planIntegrity(exp, found)
	if _, ok := got["/a"]; ok || len(got) != 3 {
		t.Fatalf("findings %+v", got)
	}
	if f := got["/b"]; f.Kind != "modified" || strings.Contains(f.Detail, "TWO") || !strings.Contains(f.Detail, "sha256") {
		t.Errorf("secret file: %+v", f)
	}
	if f := got["/c"]; f.Kind != "mode" || !strings.Contains(f.Detail, "0666") {
		t.Errorf("mode: %+v", f)
	}
	if f := got["/d"]; f.Kind != "missing" {
		t.Errorf("missing: %+v", f)
	}
}

func TestIntegrityEvents(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "named.conf")
	in := newIntegrity(filepath.Join(dir, "integrity-rendered.json"), filepath.Join(dir, "b.json"), false)
	var sent []string
	in.alert = func(ev agentapi.IntegrityEvent, detail string) { sent = append(sent, ev.Event+" "+ev.Kind) }
	clock := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	in.now = func() time.Time { return clock }

	write := func(content string) {
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f := render.File{Path: file, Content: "options {};\n", Mode: 0o644}
	write(f.Content)
	in.wrote(f, nil)
	in.keepOnly(map[string]bool{file: true})

	in.check()
	if len(sent) != 0 {
		t.Fatalf("unchanged file: %v", sent)
	}
	write("options { recursion yes; };\n")
	in.check()
	in.check() // the same finding: no second alert
	if strings.Join(sent, ",") != "found modified" {
		t.Fatalf("after a change: %v", sent)
	}
	st := in.status()
	if len(st.Findings) != 1 || !strings.Contains(st.Findings[0].Detail, "+options { recursion yes; };") {
		t.Fatalf("status %+v", st)
	}
	write("options { recursion no; };\n")
	in.check()
	if sent[len(sent)-1] != "changed modified" {
		t.Fatalf("changed again: %v", sent)
	}
	// An apply writes it back: overwritten, then resolved.
	in.wrote(f, []byte("options { recursion no; };\n"))
	write(f.Content)
	if got := strings.Join(sent[2:], ","); got != "overwritten modified,resolved " {
		t.Fatalf("after the apply: %v", sent)
	}
	in.check()
	if len(sent) != 4 || len(in.status().Findings) != 0 {
		t.Fatalf("after the apply's check: %v", sent)
	}

	// Saved and read back (without the content: no diff, a checksum).
	again := newIntegrity(filepath.Join(dir, "integrity-rendered.json"), filepath.Join(dir, "b.json"), false)
	again.alert = func(agentapi.IntegrityEvent, string) {}
	write("x\n")
	again.check()
	if fs := again.status().Findings; len(fs) != 1 || !strings.Contains(fs[0].Detail, "sha256") {
		t.Fatalf("read back: %+v", fs)
	}
	// A file no longer rendered is forgotten.
	again.keepOnly(map[string]bool{})
	if st := again.status(); st.Files != 0 || len(st.Findings) != 0 {
		t.Fatalf("after keepOnly: %+v", st)
	}
}

func TestIntegrityOffAndDry(t *testing.T) {
	in := newIntegrity(filepath.Join(t.TempDir(), "i.json"), "", false)
	in.setInterval(0, 0)
	if in.due() || in.status().Enabled {
		t.Error("off but due or enabled")
	}
	dry := newIntegrity(filepath.Join(t.TempDir(), "i.json"), "", true)
	dry.wrote(render.File{Path: "/x", Content: "y"}, nil)
	if in.packageDue() {
		t.Error("off but the package checks due")
	}
	if dry.due() || dry.packageDue() || dry.status().Files != 0 {
		t.Error("dry run records files")
	}
}

func TestUnifiedDiff(t *testing.T) {
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n"
	b := "1\n2\n3\n4\nfive\n6\n7\n8\n9\n10\n11\n"
	got := unifiedDiff("/etc/x", a, b)
	// Changes further apart than twice the context are hunks of their own.
	far := unifiedDiff("/etc/x", "a\n"+strings.Repeat("=\n", 8)+"b\n", "A\n"+strings.Repeat("=\n", 8)+"B\n")
	if strings.Count(far, "@@ -") != 2 {
		t.Errorf("far apart:\n%s", far)
	}
	want := `--- /etc/x (expected)
+++ x (found)
@@ -2,9 +2,10 @@
 2
 3
 4
-5
+five
 6
 7
 8
 9
 10
+11
`
	if got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
}
