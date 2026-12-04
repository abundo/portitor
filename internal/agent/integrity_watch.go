// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The integrity watch (dev/design-integrity.md, "As built (watch)"): a
// fanotify group marks the filesystems the checked files are on and
// reports every change there by directory and name. A change to a checked
// file starts a check of what it touched about two seconds later, so the
// periodic checks are only the safety net: for the time the agent didn't
// listen (a restart, a boot, a rescue system) and for lost events.
// Without fanotify (an old kernel, a container) the checks only poll.

// dpkgInfoDir holds the packages' file lists (<package>.list).
const dpkgInfoDir = "/var/lib/dpkg/info"

// dpkgStatus changes with every package installed, removed or upgraded.
const dpkgStatus = "/var/lib/dpkg/status"

// watchDebounce is how long the watch waits after a change before it
// checks, so that a burst of writes is one check.
const watchDebounce = 2 * time.Second

// watchRoots are the places whose filesystems are marked, beside the
// rendered files' directories.
var watchRoots = []string{"/", "/etc", "/usr", "/usr/bin", "/usr/lib", "/usr/local", "/var", "/var/lib", "/var/lib/dpkg",
	"/var/spool", "/root", "/home"}

// fanEvent is one fanotify event: the directory (by file handle) and
// the name in it; Overflow when the queue lost events.
type fanEvent struct {
	Mask       uint64
	Fsid       [2]int32
	HandleType int32
	Handle     []byte
	Name       string
	Overflow   bool
}

// parseFanotify reads the events of one read of a fanotify group made
// with FAN_REPORT_DFID_NAME. Pure.
func parseFanotify(buf []byte) []fanEvent {
	var evs []fanEvent
	le := binary.LittleEndian
	for len(buf) >= 24 {
		evLen := int(le.Uint32(buf[0:]))
		metaLen := int(le.Uint16(buf[6:]))
		if evLen < 24 || evLen > len(buf) || metaLen > evLen {
			break
		}
		ev := fanEvent{Mask: le.Uint64(buf[8:])}
		ev.Overflow = ev.Mask&unix.FAN_Q_OVERFLOW != 0
		info := buf[metaLen:evLen]
		for len(info) >= 4 {
			typ, l := info[0], int(le.Uint16(info[2:]))
			if l < 4 || l > len(info) {
				break
			}
			rec := info[4:l]
			if (typ == unix.FAN_EVENT_INFO_TYPE_DFID_NAME || typ == unix.FAN_EVENT_INFO_TYPE_DFID) && len(rec) >= 16 {
				ev.Fsid = [2]int32{int32(le.Uint32(rec[0:])), int32(le.Uint32(rec[4:]))}
				hb := int(le.Uint32(rec[8:]))
				ev.HandleType = int32(le.Uint32(rec[12:]))
				if 16+hb <= len(rec) {
					ev.Handle = append([]byte(nil), rec[16:16+hb]...)
					name := rec[16+hb:]
					if i := strings.IndexByte(string(name), 0); i >= 0 {
						name = name[:i]
					}
					ev.Name = string(name)
				}
			}
			info = info[l:]
		}
		evs = append(evs, ev)
		buf = buf[evLen:]
	}
	return evs
}

// parseDpkgList reads a package's .list: its files (and directories).
func parseDpkgList(pkg string, data []byte, into map[string]string) {
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		if p := sc.Text(); strings.HasPrefix(p, "/") && p != "/." {
			into[p] = pkg
		}
	}
}

// packagedFiles maps every packaged path to its package (from the .list
// files), and the directories they are in.
func packagedFiles() (files map[string]string, dirs map[string]bool) {
	files, dirs = map[string]string{}, map[string]bool{}
	lists, _ := filepath.Glob(filepath.Join(dpkgInfoDir, "*.list"))
	for _, l := range lists {
		data, err := os.ReadFile(l)
		if err != nil {
			continue
		}
		parseDpkgList(strings.TrimSuffix(filepath.Base(l), ".list"), data, files)
	}
	for p := range files {
		dirs[filepath.Dir(p)] = true
	}
	return files, dirs
}

// watchKind is what a changed path asks to check.
type watchKind int

const (
	watchNone     watchKind = iota
	watchRendered           // a rendered file: the rendered check
	watchQuick              // Portitor's files or dpkg's status: the quick check
	watchPackaged           // a packaged file: dpkg --verify of its package
)

// classify says what a changed path asks to check, and its package.
// The caller holds in.mu.
func (in *integrity) classify(path string) (watchKind, string) {
	if _, ok := in.expected[path]; ok {
		return watchRendered, ""
	}
	if path == dpkgStatus {
		return watchQuick, ""
	}
	for _, g := range in.portitorGlobs {
		if ok, _ := filepath.Match(g, path); ok {
			return watchQuick, ""
		}
	}
	if pkg, ok := in.packaged[path]; ok {
		return watchPackaged, pkg
	}
	if in.underUnowned(path) {
		return watchQuick, ""
	}
	return watchNone, ""
}

// interestingDir says whether a directory holds a checked file. The
// caller holds in.mu.
func (in *integrity) interestingDir(dir string) bool {
	if v, ok := in.dirInterest[dir]; ok {
		return v
	}
	v := in.interestingDirUncached(dir)
	if in.dirInterest == nil || len(in.dirInterest) > 100000 {
		in.dirInterest = map[string]bool{}
	}
	in.dirInterest[dir] = v
	return v
}

func (in *integrity) interestingDirUncached(dir string) bool {
	if in.packagedDirs[dir] || dir == filepath.Dir(dpkgStatus) || in.underUnowned(dir) {
		return true
	}
	for _, g := range in.portitorGlobs {
		if filepath.Dir(g) == dir {
			return true
		}
	}
	for p := range in.expected {
		if filepath.Dir(p) == dir {
			return true
		}
	}
	return false
}

// trigger records what a change asks to check and wakes the loop.
func (in *integrity) trigger(kind watchKind, pkg string) {
	switch kind {
	case watchRendered:
		in.trig.rendered = true
	case watchQuick:
		in.trig.quick = true
	case watchPackaged:
		if in.trig.pkgs == nil {
			in.trig.pkgs = map[string]bool{}
		}
		in.trig.pkgs[pkg] = true
	}
	select {
	case in.wake <- struct{}{}:
	default:
	}
}

// refreshPackaged reads the packages' file lists again.
func (in *integrity) refreshPackaged() {
	files, dirs := packagedFiles()
	in.mu.Lock()
	in.packaged, in.packagedDirs, in.dirInterest = files, dirs, nil
	in.mu.Unlock()
}

// watcher is the fanotify group.
type watcher struct {
	f      *os.File
	mounts map[[2]int32]int  // fsid → a directory's fd on it
	dirs   map[string]string // fsid and handle → the directory's path
}

// newWatcher makes the group and marks the filesystems of the roots.
func newWatcher(roots []string) (*watcher, error) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_REPORT_DFID_NAME|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_LARGEFILE)
	if err != nil {
		return nil, fmt.Errorf("fanotify: %w", err)
	}
	w := &watcher{f: os.NewFile(uintptr(fd), "fanotify"), mounts: map[[2]int32]int{}, dirs: map[string]string{}}
	mask := uint64(unix.FAN_MODIFY | unix.FAN_ATTRIB | unix.FAN_CREATE | unix.FAN_DELETE | unix.FAN_MOVED_FROM | unix.FAN_MOVED_TO)
	for _, r := range roots {
		var st unix.Statfs_t
		if err := unix.Statfs(r, &st); err != nil {
			continue
		}
		if _, ok := w.mounts[st.Fsid.Val]; ok {
			continue
		}
		if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, mask, unix.AT_FDCWD, r); err != nil {
			w.close()
			return nil, fmt.Errorf("fanotify mark %s: %w", r, err)
		}
		mfd, err := unix.Open(r, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0) // not O_PATH: open_by_handle_at refuses it (EBADF)
		if err != nil {
			w.close()
			return nil, err
		}
		w.mounts[st.Fsid.Val] = mfd
	}
	return w, nil
}

func (w *watcher) close() {
	for _, fd := range w.mounts {
		unix.Close(fd)
	}
	w.f.Close()
}

// dirOf resolves an event's directory handle to its path ("" when it is
// gone or on a filesystem not marked), cached.
func (w *watcher) dirOf(ev fanEvent) string {
	key := strconv.Itoa(int(ev.Fsid[0])) + ":" + strconv.Itoa(int(ev.Fsid[1])) + ":" +
		strconv.Itoa(int(ev.HandleType)) + ":" + string(ev.Handle)
	if p, ok := w.dirs[key]; ok {
		return p
	}
	mfd, ok := w.mounts[ev.Fsid]
	if !ok {
		return ""
	}
	fd, err := unix.OpenByHandleAt(mfd, unix.NewFileHandle(ev.HandleType, ev.Handle), unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return ""
	}
	p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	unix.Close(fd)
	if err != nil || strings.HasSuffix(p, " (deleted)") {
		return ""
	}
	if len(w.dirs) > 100000 {
		w.dirs = map[string]string{}
	}
	w.dirs[key] = p
	return p
}

// watch reads the group's events until ctx ends, and triggers the checks.
func (in *integrity) watch(ctx context.Context, w *watcher) {
	go func() {
		<-ctx.Done()
		w.close()
	}()
	buf := make([]byte, 64*1024)
	for {
		n, err := w.f.Read(buf)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, os.ErrClosed) {
				in.mu.Lock()
				in.watchErr = "fanotify: " + err.Error()
				in.mu.Unlock()
				slog.Error("integrity watch stopped", "err", err)
			}
			return
		}
		evs := parseFanotify(buf[:n])
		in.mu.Lock()
		for _, ev := range evs {
			if ev.Overflow {
				// Events were lost: everything is checked.
				in.lastPkg = time.Time{}
				in.trigger(watchRendered, "")
				continue
			}
			if ev.Mask&unix.FAN_ONDIR != 0 || ev.Name == "" {
				continue
			}
			dir := w.dirOf(ev)
			if dir == "" || !in.interestingDir(dir) {
				continue
			}
			if kind, pkg := in.classify(filepath.Join(dir, ev.Name)); kind != watchNone {
				in.trigger(kind, pkg)
			}
		}
		in.mu.Unlock()
	}
}

// startWatch starts the watch, or says why it can't (the checks poll).
func (in *integrity) startWatch(ctx context.Context) {
	if in.dry {
		return
	}
	in.refreshPackaged()
	roots := append([]string{}, watchRoots...)
	in.mu.Lock()
	for p := range in.expected {
		roots = append(roots, filepath.Dir(p))
	}
	in.mu.Unlock()
	w, err := newWatcher(roots)
	in.mu.Lock()
	defer in.mu.Unlock()
	if err != nil {
		in.watchErr = err.Error()
		slog.Warn("integrity: no watch, the checks only poll", "err", err)
		return
	}
	in.watching = true
	go in.watch(ctx, w)
}

// retrigger asks for the rendered check again (an apply held the lock).
func (in *integrity) retrigger() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.trigger(watchRendered, "")
}

// held says whether an update runs: the package checks wait for its end.
func (in *integrity) held(ctx context.Context) bool {
	in.mu.Lock()
	held := in.now().Before(in.base.HoldUntil)
	in.mu.Unlock()
	if !held && in.updateJob != nil {
		held, _ = in.updateJob(ctx)
	}
	return held
}

// takeTriggers returns and clears what the watch asked to check.
func (in *integrity) takeTriggers() watchTriggers {
	in.mu.Lock()
	defer in.mu.Unlock()
	t := in.trig
	in.trig = watchTriggers{}
	return t
}

// watchTriggers is what changed since the last look.
type watchTriggers struct {
	rendered, quick bool
	pkgs            map[string]bool
}

// verifyPackages runs dpkg --verify on the packages a change touched and
// takes its findings for their files.
func (in *integrity) verifyPackages(ctx context.Context, pkgs map[string]bool) {
	in.pkgMu.Lock()
	defer in.pkgMu.Unlock()
	if len(pkgs) == 0 {
		return
	}
	// One package at a time: dpkg refuses the lot when one of them is no
	// longer installed (it was removed since the change).
	var out []byte
	checked := map[string]bool{}
	for p := range pkgs {
		o, err := in.run(ctx, "dpkg", "--verify", p)
		var exit interface{ ExitCode() int }
		if err != nil && !(errors.As(err, &exit) && len(o) > 0) {
			continue
		}
		out, checked[p] = append(out, o...), true
	}
	pkgs = checked
	es := parseDpkgVerify(out)
	sums := map[string]string{}
	for _, e := range es {
		if data, err := os.ReadFile(e.Path); err == nil {
			sums[e.Path] = sum(data)
		}
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	rendered := map[string]bool{}
	for p := range in.expected {
		rendered[p] = true
	}
	inScope := func(path string) bool { return pkgs[in.packaged[path]] }
	in.applyPackaged(planPackaged(es, sums, rendered), sums, inScope)
	in.saveBaseLocked()
}
