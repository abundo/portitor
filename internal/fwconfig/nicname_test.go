// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import "testing"

func TestCheckNICName(t *testing.T) {
	for name, ok := range map[string]bool{
		"wan": true, "lan2": true, "mgmt": true, "cluster": true, "wan-guest": true, "en": true, "entry": true,
		"eth0": false, "ens18": false, "enp1s0": false, "eno1": false, "enx001122334455": false, "wlp2s0": false, "wlan0": false,
		"lo": false, "": false, "a-name-too-long-1": false, "-x": false,
		"ifb-x": false, "n64-x": false, "ovt-x": false, "ha-x": false, "vrrp4-x": false, "l3vx-1": false,
	} {
		if got := CheckNICName(name) == ""; got != ok {
			t.Errorf("CheckNICName(%q) ok = %v, want %v (%s)", name, got, ok, CheckNICName(name))
		}
	}
}

func TestNormalizeMAC(t *testing.T) {
	if m, err := NormalizeMAC("BC-24-11-AA-BB-CC"); err != nil || m != "bc:24:11:aa:bb:cc" {
		t.Errorf("got %q, %v", m, err)
	}
	for _, bad := range []string{"", "x", "00:11:22:33:44:55:66:77"} {
		if _, err := NormalizeMAC(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}
