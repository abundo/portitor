// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package oui looks up the vendor of a MAC address in Wireshark's manuf
// file, built from the IEEE registries (MA-L /24, MA-M /28, MA-S /36 and
// the CIDs), by the longest prefix that matches.
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// DefaultURL is Wireshark's manuf file, updated daily.
const DefaultURL = "https://www.wireshark.org/download/automated/data/manuf.gz"

// MaxSize limits the file, uncompressed (it is about 3 MB).
const MaxSize = 64 << 20

// maxName limits a vendor's name.
const maxName = 128

// DB maps MAC prefixes to vendors.
type DB struct {
	// byLen maps a prefix length in bits to the prefixes of that length,
	// each the MAC's top bits as a 48-bit number with the rest zero.
	byLen map[int]map[uint64]string
	lens  []int // longest first
	count int
}

// Len is the number of prefixes.
func (d *DB) Len() int {
	if d == nil {
		return 0
	}
	return d.count
}

// Parse reads a manuf file, gzipped or not: lines of a prefix
// ("00:00:0C", or "00:1B:C5:00:00:00/36"), a short name and, after a tab,
// the full name; # starts a comment. Lines it can't read are skipped. A
// file with no prefix at all is an error, so a page of HTML never
// replaces a good file.
func Parse(r io.Reader) (*DB, error) {
	br := bufio.NewReader(r)
	if magic, _ := br.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		br = bufio.NewReader(zr)
	}
	d := &DB{byLen: map[int]map[uint64]string{}}
	sc := bufio.NewScanner(io.LimitReader(br, MaxSize))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) < 2 {
			continue
		}
		prefix, bits, ok := parsePrefix(strings.TrimSpace(fields[0]))
		if !ok {
			continue
		}
		name := strings.TrimSpace(fields[1])
		if len(fields) > 2 && strings.TrimSpace(fields[2]) != "" {
			name = strings.TrimSpace(fields[2])
		}
		if name = clean(name); name == "" {
			continue
		}
		m := d.byLen[bits]
		if m == nil {
			m = map[uint64]string{}
			d.byLen[bits] = m
			d.lens = append(d.lens, bits)
		}
		if _, dup := m[prefix]; !dup {
			d.count++
		}
		m[prefix] = name
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if d.count == 0 {
		return nil, errors.New("no MAC prefixes in the file")
	}
	slices.SortFunc(d.lens, func(a, b int) int { return b - a })
	return d, nil
}

// parsePrefix reads "00:00:0C", "00-00-0C" or "00:1B:C5:00:00:00/36".
// Without a length it is the bytes given.
func parsePrefix(s string) (uint64, int, bool) {
	s, length, hasLen := strings.Cut(s, "/")
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' || r == '.' })
	if len(parts) < 3 || len(parts) > 6 {
		return 0, 0, false
	}
	var v uint64
	for _, p := range parts {
		b, err := strconv.ParseUint(p, 16, 8)
		if err != nil || len(p) != 2 {
			return 0, 0, false
		}
		v = v<<8 | b
	}
	v <<= 8 * uint(6-len(parts))
	bits := 8 * len(parts)
	if hasLen {
		n, err := strconv.Atoi(length)
		if err != nil || n < 8 || n > 48 {
			return 0, 0, false
		}
		bits = n
	}
	return v & mask(bits), bits, true
}

func mask(bits int) uint64 {
	return (uint64(1)<<48 - 1) &^ (uint64(1)<<(48-uint(bits)) - 1)
}

// clean takes control characters out of a name and limits its length.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	if len(s) > maxName {
		s = strings.ToValidUTF8(s[:maxName], "")
	}
	return strings.TrimSpace(s)
}

// ParseMAC reads a 48-bit MAC address with :, - or . separators.
func ParseMAC(s string) (uint64, error) {
	hex := strings.Map(func(r rune) rune {
		if r == ':' || r == '-' || r == '.' {
			return -1
		}
		return r
	}, s)
	if len(hex) != 12 {
		return 0, fmt.Errorf("not a MAC address: %q", s)
	}
	return strconv.ParseUint(hex, 16, 48)
}

// Lookup returns the vendor of a MAC address, "" when unknown, the
// address is no MAC or d is nil. A locally administered address has none.
func (d *DB) Lookup(mac string) string {
	if d == nil || mac == "" {
		return ""
	}
	v, err := ParseMAC(mac)
	if err != nil || v&(1<<41) != 0 {
		return ""
	}
	for _, bits := range d.lens {
		if name, ok := d.byLen[bits][v&mask(bits)]; ok {
			return name
		}
	}
	return ""
}
