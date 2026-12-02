// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package web

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"testing"
)

// The Apple profile is well-formed XML, its values escaped.
func TestAppleProfile(t *testing.T) {
	wellFormed(t, appleProfile(ipsecProfile{Name: "n", Server: "vpn.example.com", User: "alice", PKCS12: []byte{3}, UUIDSeed: "s"}))
	b := appleProfile(ipsecProfile{Name: "main <ipsec1>", Server: "vpn.example.com", User: "a&b", CA: []byte{1, 2}, UUIDSeed: "s"})
	wellFormed(t, b)
	for _, want := range []string{"<string>IKEv2</string>", "<key>AuthName</key><string>a&amp;b</string>", "com.apple.security.root",
		"<key>ExtendedAuthEnabled</key><integer>1</integer>", "main &lt;ipsec1&gt;"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in\n%s", want, b)
		}
	}
	if profileUUID("s", "vpn") != profileUUID("s", "vpn") || profileUUID("s", "vpn") == profileUUID("s", "ca") {
		t.Error("UUIDs")
	}
}

func wellFormed(t *testing.T, b []byte) {
	t.Helper()
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false // the DOCTYPE
	for {
		if _, err := d.Token(); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
	}
}
