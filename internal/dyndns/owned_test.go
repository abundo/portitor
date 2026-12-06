// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package dyndns

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/miekg/dns"

	"github.com/abundo/portitor/internal/fwconfig"
)

// ownedClient is testClient with records written before and a log of
// what SaveOwned was given.
func ownedClient(t *testing.T, owned []RRKey, claimed ...RRKey) (*Client, *fakeNS, *[][]RRKey) {
	t.Helper()
	cfg, err := NewConfig(fwconfig.DynDNS{Name: "t", Interface: "eth0", Server: "192.0.2.53", Zone: "example.com",
		Records: []fwconfig.DynDNSRecord{{Name: "home", Type: "A"}}})
	if err != nil {
		t.Fatal(err)
	}
	ns, ifc := newFakeNS(), &iface{}
	ifc.set("198.51.100.7", "")
	saved := &[][]RRKey{}
	c, err := New(cfg, Env{
		Addrs: ifc.addrs, Exchange: ns.exchange, Log: slog.New(slog.DiscardHandler),
		Now: func() time.Time { return fixedNow }, VerifyDelay: -1,
		Owned:     owned,
		SaveOwned: func(k []RRKey) error { *saved = append(*saved, k); return nil },
		Claimed:   func(k RRKey) bool { return slices.Contains(claimed, k) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, ns, saved
}

func TestOwnedNewRecordsKept(t *testing.T) {
	c, _, saved := ownedClient(t, nil)
	if err := c.Sync(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if len(*saved) != 1 || !slices.Equal((*saved)[0], []RRKey{{"home.example.com.", "A"}}) {
		t.Fatalf("saved %v", *saved)
	}
	// Written again: nothing new to keep.
	if err := c.Sync(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if len(*saved) != 1 {
		t.Errorf("saved again: %v", *saved)
	}
}

func TestOwnedStaleRemoved(t *testing.T) {
	other := RRKey{"shared.example.com.", "A"}
	c, ns, saved := ownedClient(t, []RRKey{
		{"home.example.com.", "A"}, {"old.example.com.", "A"}, {"old.example.com.", "TXT"}, other,
	}, other)
	ns.set("old.example.com. 300 IN A 198.51.100.1")
	ns.set("old.example.com. 300 IN TXT \"x\"")
	ns.set("old.example.com. 300 IN AAAA 2001:db8::1") // not ours
	ns.set("shared.example.com. 300 IN A 198.51.100.2")
	if err := c.Sync(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if got := ns.get("old.example.com.", dns.TypeA); got != nil {
		t.Errorf("old A left: %v", got)
	}
	if got := ns.get("old.example.com.", dns.TypeTXT); got != nil {
		t.Errorf("old TXT left: %v", got)
	}
	if ns.get("old.example.com.", dns.TypeAAAA) == nil || ns.get("shared.example.com.", dns.TypeA) == nil {
		t.Error("a record not ours, or another client's, was removed")
	}
	if got := ns.get("home.example.com.", dns.TypeA); len(got) != 1 {
		t.Errorf("home A = %v", got)
	}
	if last := (*saved)[len(*saved)-1]; !slices.Equal(last, []RRKey{{"home.example.com.", "A"}}) {
		t.Errorf("kept %v", last)
	}
}

func TestOwnedRemoveRefused(t *testing.T) {
	c, ns, saved := ownedClient(t, []RRKey{{"old.example.com.", "A"}})
	ns.set("old.example.com. 300 IN A 198.51.100.1")
	ns.refuse = 1
	if err := c.Sync(t.Context(), false); err == nil {
		t.Fatal("a refused removal succeeded")
	}
	if len(*saved) != 0 || ns.get("old.example.com.", dns.TypeA) == nil {
		t.Fatalf("saved %v", *saved)
	}
	// The retry removes it.
	if err := c.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ns.get("old.example.com.", dns.TypeA) != nil || len((*saved)[0]) != 0 {
		t.Errorf("after cleanup: %v, saved %v", ns.get("old.example.com.", dns.TypeA), *saved)
	}
}

// deletingProvider is fakeProvider with DeleteRecords.
type deletingProvider struct{ fakeProvider }

func (f *deletingProvider) DeleteRecords(_ context.Context, _ string, recs []libdns.Record) ([]libdns.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range recs {
		f.recs = slices.DeleteFunc(f.recs, func(o libdns.Record) bool { return o.RR() == r.RR() })
	}
	return recs, nil
}

func TestOwnedProviderCleanup(t *testing.T) {
	cfg, err := NewConfig(fwconfig.DynDNS{Provider: "cloudflare", Zone: "example.com", Records: []fwconfig.DynDNSRecord{{Name: "home", Type: "A"}}})
	if err != nil {
		t.Fatal(err)
	}
	recs := []libdns.Record{
		libdns.Address{Name: "home", TTL: time.Minute, IP: netip.MustParseAddr("198.51.100.1")},
		libdns.Address{Name: "home", TTL: time.Minute, IP: netip.MustParseAddr("198.51.100.3")},
		libdns.TXT{Name: "home", TTL: time.Minute, Text: "keep"},
	}
	owned := []RRKey{{"home.example.com.", "A"}}

	p := &deletingProvider{fakeProvider{recs: slices.Clone(recs)}}
	var saved []RRKey
	didSave := false
	c, err := New(cfg, Env{Provider: p, Owned: owned, Log: slog.New(slog.DiscardHandler),
		SaveOwned: func(k []RRKey) error { saved, didSave = k, true; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(p.recs) != 1 || p.recs[0].RR().Type != "TXT" || !didSave || len(saved) != 0 {
		t.Errorf("records %v, saved %v", p.recs, saved)
	}

	// A provider that can't delete: forgotten, left in place.
	q := &fakeProvider{recs: slices.Clone(recs)}
	saved, didSave = nil, false
	c, err = New(cfg, Env{Provider: q, Owned: owned, Log: slog.New(slog.DiscardHandler),
		SaveOwned: func(k []RRKey) error { saved, didSave = k, true; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(q.recs) != 3 || !didSave || len(saved) != 0 {
		t.Errorf("records %v, saved %v", q.recs, saved)
	}
}
