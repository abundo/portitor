// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"

	"github.com/abundo/portitor/internal/agentapi"
	"golang.org/x/sys/unix"
)

// fanBytes is one event as the kernel writes it with FAN_REPORT_DFID_NAME.
func fanBytes(mask uint64, fsid [2]int32, htype int32, handle []byte, name string) []byte {
	le := binary.LittleEndian
	rec := make([]byte, 16)
	le.PutUint32(rec[0:], uint32(fsid[0]))
	le.PutUint32(rec[4:], uint32(fsid[1]))
	le.PutUint32(rec[8:], uint32(len(handle)))
	le.PutUint32(rec[12:], uint32(htype))
	rec = append(rec, handle...)
	rec = append(rec, name...)
	rec = append(rec, 0)
	for len(rec)%4 != 0 {
		rec = append(rec, 0)
	}
	info := []byte{unix.FAN_EVENT_INFO_TYPE_DFID_NAME, 0, 0, 0}
	le.PutUint16(info[2:], uint16(4+len(rec)))
	info = append(info, rec...)
	meta := make([]byte, 24)
	le.PutUint32(meta[0:], uint32(24+len(info)))
	meta[4] = 3
	le.PutUint16(meta[6:], 24)
	le.PutUint64(meta[8:], mask)
	le.PutUint32(meta[16:], ^uint32(0)) // FAN_NOFD
	return append(meta, info...)
}

func TestParseFanotify(t *testing.T) {
	buf := fanBytes(unix.FAN_MODIFY, [2]int32{1, 2}, 1, []byte{9, 8, 7, 6, 5, 4, 3, 2}, "named.conf")
	over := make([]byte, 24)
	binary.LittleEndian.PutUint32(over[0:], 24)
	binary.LittleEndian.PutUint16(over[6:], 24)
	binary.LittleEndian.PutUint64(over[8:], unix.FAN_Q_OVERFLOW)
	buf = append(buf, over...)
	buf = append(buf, fanBytes(unix.FAN_MOVED_TO, [2]int32{1, 2}, 1, []byte{1, 2, 3, 4}, "chrony.conf")...)
	evs := parseFanotify(buf)
	if len(evs) != 3 {
		t.Fatalf("%+v", evs)
	}
	if e := evs[0]; e.Name != "named.conf" || e.Fsid != [2]int32{1, 2} || e.HandleType != 1 || len(e.Handle) != 8 || e.Overflow {
		t.Errorf("first: %+v", e)
	}
	if !evs[1].Overflow {
		t.Errorf("overflow: %+v", evs[1])
	}
	if e := evs[2]; e.Name != "chrony.conf" || e.Mask != unix.FAN_MOVED_TO {
		t.Errorf("third: %+v", e)
	}
	// A cut-off read stops, without a panic.
	if evs := parseFanotify(buf[:30]); len(evs) != 0 {
		t.Errorf("cut: %+v", evs)
	}
}

func TestWatchClassify(t *testing.T) {
	in := newIntegrity(filepath.Join(t.TempDir(), "r.json"), filepath.Join(t.TempDir(), "b.json"), false)
	in.expected = map[string]expectedFile{"/etc/bind/named.conf": {}}
	in.packaged = map[string]string{}
	parseDpkgList("openssh-server", []byte("/.\n/etc\n/etc/ssh/sshd_config\n/usr/sbin/sshd\n"), in.packaged)
	in.packagedDirs = map[string]bool{"/etc/ssh": true, "/usr/sbin": true}
	for path, want := range map[string]watchKind{
		"/etc/bind/named.conf":                       watchRendered,
		"/etc/ssh/sshd_config":                       watchPackaged,
		"/usr/bin/portitor-agent":                    watchQuick,
		"/etc/systemd/system/portitor-agent.service": watchQuick,
		dpkgStatus:        watchQuick,
		"/var/log/syslog": watchNone,
	} {
		if got, _ := in.classify(path); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
	if !in.interestingDir("/etc/bind") || !in.interestingDir("/usr/lib/portitor") || in.interestingDir("/var/log") {
		t.Error("interesting directories")
	}
	in.mu.Lock()
	k, pkg := in.classify("/usr/sbin/sshd")
	in.trigger(k, pkg)
	in.trigger(watchRendered, "")
	in.mu.Unlock()
	select {
	case <-in.wake:
	default:
		t.Error("no wake-up")
	}
	tr := in.takeTriggers()
	if !tr.rendered || tr.quick || !tr.pkgs["openssh-server"] {
		t.Errorf("triggers %+v", tr)
	}
	if tr := in.takeTriggers(); tr.rendered || len(tr.pkgs) != 0 {
		t.Errorf("not cleared: %+v", tr)
	}
}

func TestVerifyPackages(t *testing.T) {
	dir := t.TempDir()
	host := &fakePackages{verify: "??5?????? c /nonexistent/a.conf\n", query: "a\t1\tinstalled\n"}
	in := newIntegrity(filepath.Join(dir, "r.json"), filepath.Join(dir, "b.json"), false)
	in.run = host.run
	in.alert = nil
	in.packaged = map[string]string{"/nonexistent/a.conf": "a", "/nonexistent/b.conf": "b"}
	in.findings["/nonexistent/b.conf"] = findingOf("/nonexistent/b.conf")
	in.verifyPackages(context.Background(), map[string]bool{"a": true})
	st := in.status()
	// a's file is found (missing: unreadable); b's finding, out of scope, stays.
	if len(st.Findings) != 2 {
		t.Fatalf("%+v", st.Findings)
	}
}

func findingOf(path string) agentapi.IntegrityFinding {
	return agentapi.IntegrityFinding{Path: path, Class: classPackaged, Kind: "modified"}
}

func TestVerifyPackagesOneGone(t *testing.T) {
	dir := t.TempDir()
	in := newIntegrity(filepath.Join(dir, "r.json"), filepath.Join(dir, "b.json"), false)
	in.alert = nil
	in.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if args[len(args)-1] == "tree" {
			return nil, errors.New("dpkg: package 'tree' is not installed")
		}
		return []byte("??5?????? c /nonexistent/issue\n"), nil
	}
	in.packaged = map[string]string{"/nonexistent/issue": "base-files"}
	in.verifyPackages(context.Background(), map[string]bool{"base-files": true, "tree": true})
	if st := in.status(); len(st.Findings) != 1 || st.PackageError != "" {
		t.Fatalf("%+v", st)
	}
}
