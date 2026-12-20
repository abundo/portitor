// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package oui

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

const sample = `# Wireshark manuf
00:00:0C	Cisco	Cisco Systems, Inc
00:1B:C5	IeeeRegi	IEEE Registration Authority
00:1B:C5:00:00:00/36	Convergi	Converging Systems Inc.
00:1B:C5:00:10:00/36	OpenrbCo
70:B3:D5:F0:00:00/28	Bad	Bad` + "\x01" + `Name
not a line
ZZ:00:00	Bad	Bad
`

func TestLookup(t *testing.T) {
	d, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if d.Len() != 5 {
		t.Errorf("Len = %d", d.Len())
	}
	for mac, want := range map[string]string{
		"00:00:0c:12:34:56": "Cisco Systems, Inc",
		"00-00-0C-12-34-56": "Cisco Systems, Inc",
		"00:1b:c5:00:00:01": "Converging Systems Inc.",
		"00:1b:c5:00:1f:ff": "OpenrbCo",
		"00:1b:c5:00:20:00": "IEEE Registration Authority",
		"70:b3:d5:f0:12:34": "BadName",
		"02:00:0c:12:34:56": "", // locally administered
		"00:00:0d:00:00:00": "",
		"nonsense":          "",
		"":                  "",
	} {
		if got := d.Lookup(mac); got != want {
			t.Errorf("Lookup(%q) = %q, want %q", mac, got, want)
		}
	}
	var nilDB *DB
	if nilDB.Lookup("00:00:0c:12:34:56") != "" {
		t.Error("nil DB")
	}
}

func TestParseGzip(t *testing.T) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(sample))
	w.Close()
	d, err := Parse(&b)
	if err != nil || d.Lookup("00:00:0c:00:00:01") != "Cisco Systems, Inc" {
		t.Fatal(d, err)
	}
}

func TestParseEmpty(t *testing.T) {
	if _, err := Parse(strings.NewReader("<html>not found</html>")); err == nil {
		t.Error("no error for a file without prefixes")
	}
}
