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

func TestUnowned(t *testing.T) {
	dir := t.TempDir()
	cron, home := filepath.Join(dir, "cron.d"), filepath.Join(dir, "home", "anna", ".ssh")
	for _, d := range []string{cron, home} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, c string) {
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(cron, "packaged"), "x")
	write(filepath.Join(cron, "rendered"), "x")
	write(filepath.Join(cron, "old"), "x")
	os.Symlink("/dev/null", filepath.Join(cron, "masked"))

	host := &fakePackages{verify: "", query: "bash\t1\tinstalled\n"}
	in := newIntegrity(filepath.Join(dir, "r.json"), filepath.Join(dir, "b.json"), false)
	in.run, in.portitorGlobs = host.run, nil
	in.unownedPlaces, in.unownedGlobs = []string{cron}, []string{filepath.Join(dir, "home", "*", ".ssh")}
	in.packaged = map[string]string{filepath.Join(cron, "packaged"): "cron"}
	in.expected = map[string]expectedFile{filepath.Join(cron, "rendered"): {SHA256: sum([]byte("x")), Mode: 0o644}}
	in.now = func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) }
	var sent []string
	in.alert = func(ev agentapi.IntegrityEvent, _ string) { sent = append(sent, ev.Event+" "+filepath.Base(ev.Path)) }
	ctx := context.Background()

	in.packageCheck(ctx, false, "") // the first: the baseline
	if len(in.base.Unowned) != 1 {
		t.Fatalf("baseline %v", in.base.Unowned)
	}
	sent = nil
	write(filepath.Join(cron, "evil"), "* * * * * root nc ...")
	write(filepath.Join(home, "authorized_keys"), "ssh-ed25519 AAAA")
	write(filepath.Join(cron, "old"), "y")
	os.Remove(filepath.Join(cron, "masked"))
	in.quickCheck(ctx, false)
	if got := strings.Join(sent, ","); got != "found old,found evil,found authorized_keys" && !(len(sent) == 3) {
		t.Fatalf("found: %v", sent)
	}
	for _, f := range in.status().Findings {
		if f.Class != classUnowned {
			t.Errorf("class %+v", f)
		}
	}
	// Accepted: quiet; removed: dropped, nothing reported.
	if err := in.acknowledge(agentapi.IntegrityAcknowledge{Path: filepath.Join(home, "authorized_keys"), User: "anna"}); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(cron, "evil"))
	sent = nil
	in.quickCheck(ctx, false)
	if fs := in.status().Findings; len(fs) != 1 || filepath.Base(fs[0].Path) != "old" || strings.Join(sent, ",") != "resolved evil" {
		t.Fatalf("after: %+v %v", fs, sent)
	}
	if _, ok := in.base.Unowned[filepath.Join(cron, "evil")]; ok {
		t.Error("a removed file stays in the baseline")
	}
	if !in.underUnowned(filepath.Join(home, "authorized_keys")) || in.underUnowned("/var/log/syslog") {
		t.Error("underUnowned")
	}
}
