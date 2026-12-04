// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abundo/portitor/internal/agentapi"
)

func TestParseDpkgVerify(t *testing.T) {
	out := "??5??????   /usr/bin/foo\n" +
		"??5?????? c /etc/foo.conf\n" +
		"missing   c /etc/gone.conf\n" +
		"missing     /usr/share/x\n" +
		"???????T?   /usr/bin/timeonly\n" +
		"garbage\n"
	got := parseDpkgVerify([]byte(out))
	want := []dpkgEntry{{"/usr/bin/foo", false, false}, {"/etc/foo.conf", false, true},
		{"/etc/gone.conf", true, true}, {"/usr/share/x", true, false}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseDpkgQuery(t *testing.T) {
	got := parseDpkgQuery([]byte("bash\t5.2-1\tinstalled\nold\t1\tconfig-files\nlibc6:amd64\t2.41\tinstalled\n"))
	if len(got) != 2 || got["bash"] != "5.2-1" || got["libc6:amd64"] != "2.41" {
		t.Errorf("%v", got)
	}
}

func TestPlanPackagesAndPortitor(t *testing.T) {
	f, ok := planPackages(map[string]string{"a": "1", "b": "1", "c": "1"}, map[string]string{"a": "1", "b": "2", "d": "1"})
	if !ok || f.Detail != "changed b 1 -> 2\nremoved c 1\ninstalled d 1" {
		t.Errorf("%+v", f)
	}
	if _, ok := planPackages(map[string]string{"a": "1"}, map[string]string{"a": "1"}); ok {
		t.Error("no change, a finding")
	}
	got := planPortitor(map[string]string{"/x": "1", "/y": "1", "/z": "1"}, map[string]string{"/x": "1", "/y": "2", "/new": "3"})
	if len(got) != 3 || got["/y"].Kind != "modified" || got["/z"].Kind != "missing" || got["/new"].Kind != "modified" {
		t.Errorf("%+v", got)
	}
	p := planPackaged([]dpkgEntry{{Path: "/etc/a"}, {Path: "/etc/rendered"}, {Path: "/etc/b", Missing: true}},
		map[string]string{"/etc/a": "s"}, map[string]bool{"/etc/rendered": true})
	if len(p) != 2 || p["/etc/a"].Kind != "modified" || p["/etc/b"].Kind != "missing" {
		t.Errorf("%+v", p)
	}
}

// fakePackages is a host for the package checks.
type fakePackages struct {
	verify, query string
}

func (f *fakePackages) run(_ context.Context, name string, _ ...string) ([]byte, error) {
	if name == "dpkg" {
		return []byte(f.verify), nil
	}
	return []byte(f.query), nil
}

func TestPackageCheck(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "foo.conf")
	bin := filepath.Join(dir, "portitor-agent")
	for p, c := range map[string]string{conf: "edited\n", bin: "v1"} {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	host := &fakePackages{verify: "??5?????? c " + conf + "\n", query: "bash\t1\tinstalled\n"}
	clock := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	newIn := func() (*integrity, *[]string) {
		in := newIntegrity(filepath.Join(dir, "r.json"), filepath.Join(dir, "b.json"), false)
		in.run, in.portitorGlobs = host.run, []string{filepath.Join(dir, "portitor*")}
		in.unownedPlaces, in.unownedGlobs = []string{filepath.Join(dir, "cron.d")}, nil
		in.now = func() time.Time { return clock }
		var sent []string
		in.alert = func(ev agentapi.IntegrityEvent, _ string) { sent = append(sent, ev.Event+" "+ev.Path) }
		return in, &sent
	}
	in, sent := newIn()
	ctx := context.Background()

	// The first check takes everything as it is: no alert but the baseline's.
	in.packageCheck(ctx, false, "")
	if strings.Join(*sent, ",") != "rebaselined " || len(in.status().Findings) != 0 || len(in.status().Acknowledged) != 1 {
		t.Fatalf("first check: %v %+v", *sent, in.status())
	}
	// Changes outside an update.
	*sent = nil
	host.query = "bash\t2\tinstalled\n"
	os.WriteFile(conf, []byte("edited again\n"), 0o644)
	os.WriteFile(bin, []byte("v2"), 0o755)
	in.packageCheck(ctx, false, "")
	if strings.Join(*sent, ",") != "found "+conf+",found "+bin+",found packages" {
		t.Fatalf("changes: %v", *sent)
	}
	// The same again, and after a restart: no new alerts.
	in.packageCheck(ctx, false, "")
	in, sent2 := newIn()
	in.expected = map[string]expectedFile{}
	in.packageCheck(ctx, false, "")
	if len(*sent) != 3 || len(*sent2) != 0 || len(in.status().Findings) != 3 {
		t.Fatalf("again: %v, after a restart: %v", *sent, *sent2)
	}
	// Acknowledged: quiet, and kept across a restart.
	for _, p := range []string{conf, packagesPath, bin} {
		if err := in.acknowledge(agentapi.IntegrityAcknowledge{Path: p, User: "anna", Comment: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	in, sent = newIn()
	in.expected = map[string]expectedFile{}
	in.packageCheck(ctx, false, "")
	if len(*sent) != 0 || len(in.status().Findings) != 0 {
		t.Fatalf("after acknowledging: %v %+v", *sent, in.status().Findings)
	}
	// A rendered finding can't be acknowledged.
	in.findings["/etc/r"] = agentapi.IntegrityFinding{Path: "/etc/r", Class: classRendered}
	if err := in.acknowledge(agentapi.IntegrityAcknowledge{Path: "/etc/r", User: "anna"}); err == nil {
		t.Error("rendered acknowledged")
	}
	delete(in.findings, "/etc/r")

	// An update: a change made since the last check is reported at its
	// begin and stays one after it; held from its begin, the update's own
	// changes the baseline at its end.
	host.query = "bash\t2\tinstalled\nnmap\t1\tinstalled\n"
	in.updateBegin(ctx)
	if strings.Join(*sent, ",") != "found packages" {
		t.Fatalf("at the update's begin: %v", *sent)
	}
	*sent = nil
	host.query = "bash\t3\tinstalled\n"
	os.WriteFile(bin, []byte("v3"), 0o755)
	in.packageCheck(ctx, false, "")
	if len(*sent) != 0 || !in.status().Updating {
		t.Fatalf("held: %v", *sent)
	}
	host.query = "bash\t3\tinstalled\nnmap\t1\tinstalled\n"
	in.packageCheck(ctx, true, "an update")
	if fs := in.status().Findings; strings.Join(*sent, ",") != "rebaselined " || len(fs) != 1 || fs[0].Path != packagesPath ||
		!strings.Contains(fs[0].Detail, "installed nmap") || in.status().Updating {
		t.Fatalf("after the update: %v %+v", *sent, in.status())
	}
	// ... and stays one at the next check.
	in.packageCheck(ctx, false, "")
	if fs := in.status().Findings; len(*sent) != 1 || len(fs) != 1 || fs[0].Detail != "installed nmap 1" {
		t.Fatalf("the next check: %v %+v", *sent, fs)
	}
	if err := in.acknowledge(agentapi.IntegrityAcknowledge{Path: packagesPath, User: "anna"}); err != nil {
		t.Fatal(err)
	}
	*sent = nil
	// A package's file changed before an update is no longer accepted by it.
	os.WriteFile(conf, []byte("before the update\n"), 0o644)
	in.packageCheck(ctx, true, "an update")
	if fs := in.status().Findings; len(fs) != 1 || fs[0].Path != conf {
		t.Fatalf("packaged change across an update: %+v", fs)
	}
	in.acknowledge(agentapi.IntegrityAcknowledge{Path: conf, User: "anna"})
	*sent = nil
	// The Debian upgrade job ending is an update too.
	*sent = nil
	host.query = "bash\t4\tinstalled\n"
	clock = clock.Add(time.Hour)
	in.updateJob = func(context.Context) (bool, time.Time) { return false, clock.Add(-time.Minute) }
	in.packageCheck(ctx, false, "")
	if strings.Join(*sent, ",") != "rebaselined " {
		t.Fatalf("after the upgrade job: %v", *sent)
	}
	in.updateJob = func(context.Context) (bool, time.Time) { return true, time.Time{} }
	host.query = "bash\t5\tinstalled\n"
	in.packageCheck(ctx, false, "")
	if len(*sent) != 1 {
		t.Fatalf("while the upgrade job runs: %v", *sent)
	}
	// A rendered file a package owns is the rendered check's alone.
	in.updateJob = nil
	in.base.Packages = map[string]string{"bash": "5"}
	in.expected[conf] = expectedFile{}
	os.WriteFile(conf, []byte("third\n"), 0o644)
	in.packageCheck(ctx, false, "")
	if len(in.status().Findings) != 0 {
		t.Fatalf("rendered conffile: %+v", in.status().Findings)
	}
}
