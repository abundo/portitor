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
		e.Interface != "eth0" || e.Proto != "TCP" || e.AppProto != "http" || e.SignatureID != 2100498 || e.Rev != 7 ||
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
