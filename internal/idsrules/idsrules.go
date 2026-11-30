// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package idsrules downloads the IDS ruleset (fwconfig.IDSRuleset) and
// writes it as the files Suricata reads (render.IDSRulesFile and the
// classification file): from a .tar.gz of .rules files, as
// Emerging Threats publishes them, or from one .rules file.
package idsrules

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/abundo/portitor/internal/dnsblocklist"
	"github.com/abundo/portitor/internal/render"
)

const (
	// MaxDownload bounds the download (ET Open's is some 5 MB) and
	// MaxUnpacked what it unpacks to.
	MaxDownload = 100 << 20
	MaxUnpacked = 400 << 20
)

// Validator is a download's ETag and Last-Modified, for a conditional
// request the next time.
type Validator = dnsblocklist.Validator

// Result is a download.
type Result struct {
	// NotModified: the server said the ruleset is unchanged; nothing was
	// written.
	NotModified bool
	// Rules counts the enabled rules, Files the .rules files read.
	Rules, Files int
	Validator    Validator
}

// Fetch downloads the ruleset at url into tmpDir and, unless it is not
// modified since prev, writes its files into dir, each replaced at once
// (a rename), so a Suricata reloading meanwhile reads a whole file.
func Fetch(ctx context.Context, client *http.Client, url string, prev Validator, userAgent, tmpDir, dir string) (*Result, error) {
	f, v, err := dnsblocklist.Download(ctx, client, url, prev, userAgent, tmpDir, MaxDownload)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return &Result{NotModified: true, Validator: v}, nil
	}
	defer func() {
		f.Close()
		os.Remove(f.Name())
	}()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	res := &Result{Validator: v}
	files, err := unpack(f, res)
	if err != nil {
		return nil, err
	}
	if res.Rules == 0 {
		return nil, errors.New("not a ruleset: no enabled rules")
	}
	return res, install(dir, files)
}

// unpack reads a .tar.gz, a .gz of one rules file, or a plain rules file
// into the files to install.
func unpack(r io.Reader, res *Result) (map[string][]byte, error) {
	br := bufio.NewReader(r)
	magic, _ := br.Peek(2)
	var rd io.Reader = br
	if bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		rd = gz
	}
	lim := &limited{r: rd, left: MaxUnpacked}
	data := bufio.NewReader(lim)
	// A tar archive has "ustar" at offset 257.
	head, _ := data.Peek(262)
	if len(head) == 262 && string(head[257:262]) == "ustar" {
		return untar(data, res)
	}
	rules, err := io.ReadAll(data)
	if err != nil {
		return nil, err
	}
	res.Files = 1
	res.Rules = countRules(rules)
	return map[string][]byte{render.IDSRulesFile: rules}, nil
}

// untar takes the archive's .rules files, in name order, as one rules
// file, and its classification file; the rest is left out.
func untar(r io.Reader, res *Result) (map[string][]byte, error) {
	tr := tar.NewReader(r)
	rules := map[string][]byte{}
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		base := path.Base(h.Name)
		switch {
		case strings.HasSuffix(base, ".rules"):
		case base == render.IDSClassificationFile:
		default:
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(base, ".rules") {
			rules[h.Name] = b
		} else {
			out[base] = b
		}
	}
	var all bytes.Buffer
	names := slices.Sorted(maps.Keys(rules))
	for _, n := range names {
		b := rules[n]
		all.Write(b)
		if len(b) > 0 && b[len(b)-1] != '\n' {
			all.WriteByte('\n')
		}
	}
	res.Files = len(names)
	res.Rules = countRules(all.Bytes())
	out[render.IDSRulesFile] = all.Bytes()
	return out, nil
}

// countRules counts the lines that are rules: not empty, not comments
// (Emerging Threats ships the disabled ones commented out).
func countRules(b []byte) int {
	n := 0
	for line := range bytes.Lines(b) {
		line = bytes.TrimSpace(line)
		if len(line) > 0 && line[0] != '#' {
			n++
		}
	}
	return n
}

// install writes the files into dir. The classification file is always
// there (empty when the ruleset has none), so Suricata finds what its
// config names.
func install(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{render.IDSClassificationFile, render.IDSRulesFile} {
		if err := writeAtomic(filepath.Join(dir, name), files[name]); err != nil {
			return err
		}
	}
	return nil
}

// Prepare makes sure dir has the ruleset's files, empty when never
// downloaded, before a Suricata reads them.
func Prepare(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{render.IDSClassificationFile, render.IDSRulesFile} {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			if err := writeAtomic(p, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeAtomic(p string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".tmp-")
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return err
	}
	return os.Rename(f.Name(), p)
}

// limited fails, rather than truncates, past its limit: a cut-off
// ruleset would silently lose rules.
type limited struct {
	r    io.Reader
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, fmt.Errorf("unpacks to more than %d MiB", MaxUnpacked>>20)
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}
