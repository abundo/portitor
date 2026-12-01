// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"encoding/json"
	"testing"
	"time"
)

func TestParseJournalAlert(t *testing.T) {
	eve := `{"timestamp":"2026-11-30T18:01:02.123456+0100","flow_id":1234,"in_iface":"eth0","event_type":"alert",` +
		`"src_ip":"::ffff:198.51.100.7","src_port":4444,"dest_ip":"192.168.1.10","dest_port":80,"proto":"TCP","app_proto":"http",` +
		`"alert":{"action":"allowed","gid":1,"signature_id":2100498,"rev":7,"signature":"GPL ATTACK_RESPONSE id check returned root","category":"Potentially Bad Traffic","severity":2}}`
	rec, _ := json.Marshal(map[string]string{"MESSAGE": eve, "__REALTIME_TIMESTAMP": "1"})
	e, ok := parseJournalAlert(rec)
	if !ok {
		t.Fatal("not parsed")
	}
	want := time.Date(2026, 11, 30, 17, 1, 2, 123456000, time.UTC)
	if !e.Time.Equal(want) || e.Src != "198.51.100.7" || e.SrcPort != 4444 || e.Dst != "192.168.1.10" || e.DstPort != 80 ||
		e.Proto != "TCP" || e.AppProto != "http" || e.SignatureID != 2100498 || e.Rev != 7 ||
		e.Severity != 2 || e.Category != "Potentially Bad Traffic" || e.FlowID != 1234 {
		t.Errorf("%+v", e)
	}

	for _, msg := range []string{
		`{"event_type":"flow","src_ip":"1.2.3.4","dest_ip":"5.6.7.8"}`,
		`{"event_type":"alert","src_ip":"nope","dest_ip":"5.6.7.8"}`,
		`not json`,
	} {
		rec, _ := json.Marshal(map[string]string{"MESSAGE": msg})
		if _, ok := parseJournalAlert(rec); ok {
			t.Errorf("parsed %s", msg)
		}
	}
}

func TestParseIDSLost(t *testing.T) {
	nflog := "  100   1234     0 2 65535      1  1\n  101 3925468301     0 2 65535      1  1\n"
	netlink := `sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode
000000003d45d186 0   2784087678 00000000 0        0        0     2        0        24105
00000000aaaaaaaa 12  1234       00000000 0        0        0     2        5        24106
00000000bbbbbbbb 12  3925468301 00000000 0        0        0     2        42       24107
`
	if n, ok := parseIDSLost(nflog, netlink, 101); !ok || n != 42 {
		t.Errorf("group 101: %d %v, want 42 true", n, ok)
	}
	if _, ok := parseIDSLost(nflog, netlink, 102); ok {
		t.Error("group 102: no listener, want ok false")
	}
	if _, ok := parseIDSLost("", netlink, 101); ok {
		t.Error("empty nfnetlink_log: want ok false")
	}
}

func TestConnApp(t *testing.T) {
	for _, c := range []struct {
		mark    uint32
		app     string
		pending bool
	}{
		{5, "", false},
		{0x80000005, "", true},
		{0x81000005, "tls", true},
		{0x45000005, "ssh", false},
		{0x7f000005, "unknown", false},
	} {
		if app, pending := connApp(c.mark); app != c.app || pending != c.pending {
			t.Errorf("%#x: %q %v, want %q %v", c.mark, app, pending, c.app, c.pending)
		}
	}
}
