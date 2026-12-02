// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/abundo/portitor/web"
)

// droppedEnv marks the copy of portitor-config that runAsOwner started, so
// it never starts another.
const droppedEnv = "PORTITOR_DROPPED"

// runAsOwner runs this command again as the owner of the data directory
// when it was run as root and the directory is another user's (the service
// user's), and exits with its status: root may run every command, and
// never leaves root-owned files behind. It returns when no drop is needed.
func runAsOwner(cfg *web.Config) error {
	if os.Geteuid() != 0 || os.Getenv(droppedEnv) != "" || cfg.Dir() == "" {
		return nil
	}
	fi, err := os.Stat(cfg.Dir())
	if err != nil {
		return nil
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil
	}
	cred := &syscall.Credential{Uid: st.Uid, Gid: st.Gid}
	env := append(os.Environ(), droppedEnv+"=1")
	if u, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10)); err == nil {
		if gid, err := strconv.ParseUint(u.Gid, 10, 32); err == nil {
			cred.Gid = uint32(gid)
		}
		if gids, err := u.GroupIds(); err == nil {
			for _, g := range gids {
				if n, err := strconv.ParseUint(g, 10, 32); err == nil {
					cred.Groups = append(cred.Groups, uint32(n))
				}
			}
		}
		env = append(env, "HOME="+u.HomeDir, "USER="+u.Username, "LOGNAME="+u.Username)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	// The same name, so it is portitor-config again.
	argv0 := filepath.Join(filepath.Dir(exe), filepath.Base(os.Args[0]))
	if _, err := os.Stat(argv0); err != nil {
		argv0 = os.Args[0]
	}
	c := exec.Command(exe, os.Args[1:]...)
	c.Args[0] = argv0
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.Env = env
	c.Dir = "/"
	c.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	// The terminal's signals reach both; a kill of this one is passed on.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	if err := c.Start(); err != nil {
		return fmt.Errorf("run as the data directory's owner: %w", err)
	}
	go func() {
		for s := range sigs {
			_ = c.Process.Signal(s)
		}
	}()
	err = c.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.Exit(ee.ExitCode())
	}
	if err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
