// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package idsrules

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"rules/", "rules/b.rules", "rules/a.rules", "rules/classification.config", "rules/LICENSE", "rules/link.rules"} {
		content, ok := files[name]
		if !ok {
			continue
		}
		h := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}
		switch {
		case strings.HasSuffix(name, "/"):
			h.Typeflag, h.Size = tar.TypeDir, 0
		case name == "rules/link.rules":
			h.Typeflag, h.Size, h.Linkname = tar.TypeSymlink, 0, "/etc/shadow"
			content = ""
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestFetchTarGz(t *testing.T) {
	body := tarGz(t, map[string]string{
		"rules/":                      "",
		"rules/a.rules":               "# comment\nalert tcp any any -> any any (msg:\"a\"; sid:1;)\n#alert ip any any -> any any (sid:2;)",
		"rules/b.rules":               "alert udp any any -> any any (msg:\"b\"; sid:3;)\n",
		"rules/classification.config": "config classification: trojan-activity,A Network Trojan was detected,1\n",
		"rules/LICENSE":               "text",
		"rules/link.rules":            "",
	})
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Write(body)
	}))
	defer srv.Close()
	dir := t.TempDir()
	res, err := Fetch(context.Background(), srv.Client(), srv.URL, Validator{}, "test", t.TempDir(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rules != 2 || res.Files != 2 || res.Validator.ETag != `"v1"` {
		t.Errorf("result %+v", res)
	}
	rules, _ := os.ReadFile(filepath.Join(dir, "suricata.rules"))
	// In name order, a's last line ended.
	if !strings.HasPrefix(string(rules), "# comment\nalert tcp") || !strings.Contains(string(rules), "(sid:2;)\nalert udp") {
		t.Errorf("rules:\n%s", rules)
	}
	if c, _ := os.ReadFile(filepath.Join(dir, "classification.config")); !strings.Contains(string(c), "trojan-activity") {
		t.Errorf("classification: %q", c)
	}
	if _, err := os.Stat(filepath.Join(dir, "LICENSE")); err == nil {
		t.Error("LICENSE written")
	}

	res, err = Fetch(context.Background(), srv.Client(), srv.URL, res.Validator, "test", t.TempDir(), dir)
	if err != nil || !res.NotModified {
		t.Fatalf("second: %+v %v", res, err)
	}
}

func TestFetchPlainAndEmpty(t *testing.T) {
	body := "alert tcp any any -> any any (sid:1;)\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
	defer srv.Close()
	dir := t.TempDir()
	res, err := Fetch(context.Background(), srv.Client(), srv.URL, Validator{}, "test", t.TempDir(), dir)
	if err != nil || res.Rules != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	body = "# nothing\n"
	if _, err := Fetch(context.Background(), srv.Client(), srv.URL, Validator{}, "test", t.TempDir(), dir); err == nil {
		t.Error("an empty ruleset was taken")
	}
	// The old one stays.
	if b, _ := os.ReadFile(filepath.Join(dir, "suricata.rules")); !strings.Contains(string(b), "sid:1") {
		t.Errorf("rules replaced: %q", b)
	}
}

func TestPrepare(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rules")
	if err := Prepare(dir); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "suricata.rules"), []byte("x"), 0o644)
	if err := Prepare(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "suricata.rules")); string(b) != "x" {
		t.Error("Prepare replaced a downloaded ruleset")
	}
}
