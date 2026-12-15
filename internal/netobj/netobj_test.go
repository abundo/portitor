// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package netobj

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/abundo/portitor/models"
)

func TestNames(t *testing.T) {
	for _, s := range []string{"nas", "web-1", "Office_LAN", "a.b", "1host", "a b", "x/y", "Kontor Göteborg", "be.ef"} {
		if !ValidName(s) || !IsName(s) {
			t.Errorf("%q should be a name", s)
		}
	}
	for _, s := range []string{"", "default", "any", "fd00::1", "10.0.0.0/8", "10.0.0.256", "@list", " a", "a\tb"} {
		if ValidName(s) {
			t.Errorf("%q should not be a valid name", s)
		}
	}
	// Hex-only words are names: without ':' they are no IPv6 address.
	if !IsName("cafe") || IsName("fd00::1") || IsName("192.168.1.1") {
		t.Error("IsName misclassifies")
	}
}

func TestExpand(t *testing.T) {
	s := New([]models.AddressObject{
		{Name: "nas", Addresses: models.StringList{"192.168.1.10", "fd00::10"}},
		{Name: "lan", Addresses: models.StringList{"192.168.1.0/24", "fd00::/64"}},
		{Name: "twice", Addresses: models.StringList{"10.0.0.1", "10.0.0.2"}},
	})
	got, err := s.Expand([]string{"nas", "10.0.0.0/8", "nas"})
	if err != nil || strings.Join(got, " ") != "192.168.1.10 fd00::10 10.0.0.0/8" {
		t.Errorf("Expand: %v %v", got, err)
	}
	if got, _ := s.Prefixes([]string{"nas"}); strings.Join(got, " ") != "192.168.1.10/32 fd00::10/128" {
		t.Errorf("Prefixes: %v", got)
	}
	if _, err := s.Hosts([]string{"lan"}); err == nil || !strings.Contains(err.Error(), "not a host") {
		t.Errorf("Hosts(lan): %v", err)
	}
	if got, err := s.Host("nas"); err != nil || len(got) != 2 {
		t.Errorf("Host(nas): %v %v", got, err)
	}
	if _, err := s.Host("twice"); err == nil {
		t.Error("Host needs at most one address per version")
	}
	if got, _ := s.Host("192.0.2.1"); len(got) != 1 || got[0] != "192.0.2.1" {
		t.Errorf("Host literal: %v", got)
	}
	if _, err := s.Expand([]string{"ghost"}); err == nil {
		t.Error("unknown name must fail")
	}
}

func TestLists(t *testing.T) {
	objs := []models.AddressObject{
		{Name: "nas", Addresses: models.StringList{"192.168.1.10", "fd00::10"}},
		{Name: "web", Addresses: models.StringList{"192.168.1.11"}},
	}
	s := New(objs,
		models.AddressList{Name: "servers", Entries: models.StringList{"nas", "web", "10.0.0.0/8"}},
		models.AddressList{Name: "all", Entries: models.StringList{"servers", "192.168.1.10", "198.51.100.1"}},
		models.AddressList{Name: "loop1", Entries: models.StringList{"loop2"}},
		models.AddressList{Name: "loop2", Entries: models.StringList{"loop1"}},
		models.AddressList{Name: "ghost", Entries: models.StringList{"nobody"}},
	)
	if !s.IsList("all") || s.IsList("nas") || !s.Has("nas") || s.Has("nobody") {
		t.Error("IsList/Has misclassify")
	}
	got, err := s.Expand([]string{"all"})
	if err != nil || strings.Join(got, " ") != "192.168.1.10 fd00::10 192.168.1.11 10.0.0.0/8 198.51.100.1" {
		t.Errorf("Expand(all): %v %v", got, err)
	}
	if _, err := s.Expand([]string{"loop1"}); err == nil || !strings.Contains(err.Error(), "contains itself") {
		t.Errorf("cycle: %v", err)
	}
	if _, err := s.Expand([]string{"ghost"}); err == nil || !strings.Contains(err.Error(), `"nobody"`) {
		t.Errorf("unknown entry: %v", err)
	}
	if _, err := s.Hosts([]string{"servers"}); err == nil {
		t.Error("a list with a prefix is not hosts")
	}
}

func TestRangePrefixes(t *testing.T) {
	for _, c := range []struct{ start, end, want string }{
		{"192.168.1.2", "192.168.1.19", "192.168.1.2/31 192.168.1.4/30 192.168.1.8/29 192.168.1.16/30"},
		{"192.168.1.20", "192.168.1.39", "192.168.1.20/30 192.168.1.24/29 192.168.1.32/29"},
		{"10.0.0.0", "10.0.0.255", "10.0.0.0/24"},
		{"10.0.0.7", "10.0.0.7", "10.0.0.7/32"},
		{"0.0.0.0", "255.255.255.255", "0.0.0.0/0"},
		{"2001:db8::10", "2001:db8::1f", "2001:db8::10/124"},
		{"10.0.0.9", "10.0.0.8", ""},
	} {
		var got []string
		for _, p := range RangePrefixes(netip.MustParseAddr(c.start), netip.MustParseAddr(c.end)) {
			got = append(got, p.String())
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s-%s: %s, want %s", c.start, c.end, s, c.want)
		}
	}
}
