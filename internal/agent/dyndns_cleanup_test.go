// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/abundo/portitor/internal/dyndns"
	"github.com/abundo/portitor/internal/fwconfig"
)

// updateServer is a nameserver on 127.0.0.1 that keeps the UPDATEs'
// deletions of whole RRsets, refusing the first refuse of them.
type updateServer struct {
	addr    string
	mu      sync.Mutex
	deleted []string
	refuse  int
}

func newUpdateServer(t *testing.T) *updateServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	u := &updateServer{addr: pc.LocalAddr().String()}
	srv := &dns.Server{PacketConn: pc, MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Opcode == dns.OpcodeUpdate {
			u.mu.Lock()
			if u.refuse > 0 {
				u.refuse--
				m.Rcode = dns.RcodeRefused
			} else {
				for _, rr := range r.Ns {
					if rr.Header().Class == dns.ClassANY {
						u.deleted = append(u.deleted, rr.Header().Name+" "+dns.TypeToString[rr.Header().Rrtype])
					}
				}
			}
			u.mu.Unlock()
		}
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	<-started
	return u
}

func (u *updateServer) deletes() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.deleted...)
}

func gone(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, fs.ErrNotExist)
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDyndnsCleanupRemoved(t *testing.T) {
	srv := newUpdateServer(t)
	m := newDyndnsManager(false, t.TempDir())
	defer m.Stop()
	cfg := fwconfig.DynDNS{Name: "old", Interface: "eth0", Server: srv.addr, Zone: "example.com",
		Records: []fwconfig.DynDNSRecord{{Name: "home", Type: "A"}}}
	k := dyndnsKey{"main", "old"}
	file := m.stateFile(k, dyndnsPlace(cfg))
	st := dyndnsState{Instance: "main", Config: cfg, Records: []dyndns.RRKey{{Name: "home.example.com.", Type: "A"}}}
	if err := writeJSON(file, st, 0o600); err != nil {
		t.Fatal(err)
	}

	// An HA standby (or no document yet) deletes nothing.
	m.Pause()
	if gone(file) {
		t.Fatal("pause removed the state")
	}

	// Taken out: deleted, refused once and retried, then the file goes.
	srv.mu.Lock()
	srv.refuse = 1
	srv.mu.Unlock()
	m.Reconcile(nil)
	m.mu.Lock()
	j := m.janitors[file]
	m.mu.Unlock()
	if j == nil {
		t.Fatal("no cleanup started")
	}
	// The first retry is 10 s away: run the next try now by restarting.
	eventually(t, "the refusal", func() bool { srv.mu.Lock(); defer srv.mu.Unlock(); return srv.refuse == 0 })
	m.Pause()
	m.Reconcile(nil)
	eventually(t, "the state removed", func() bool { return gone(file) })
	if d := srv.deletes(); len(d) != 1 || d[0] != "home.example.com. A" {
		t.Errorf("deletes %v", d)
	}
	eventually(t, "the cleanup done", func() bool { m.mu.Lock(); defer m.mu.Unlock(); return len(m.janitors) == 0 })
}

func TestDyndnsCleanupClaimed(t *testing.T) {
	srv := newUpdateServer(t)
	m := newDyndnsManager(false, t.TempDir())
	defer m.Stop()
	old := fwconfig.DynDNS{Name: "old", Interface: "eth0", Server: srv.addr, Zone: "example.com",
		Records: []fwconfig.DynDNSRecord{{Name: "home", Type: "A"}}}
	file := m.stateFile(dyndnsKey{"main", "old"}, dyndnsPlace(old))
	st := dyndnsState{Instance: "main", Config: old, Records: []dyndns.RRKey{{Name: "home.example.com.", Type: "A"}}}
	if err := writeJSON(file, st, 0o600); err != nil {
		t.Fatal(err)
	}
	// Renamed, as a virtual firewall's rename does: the new client keeps
	// the record, the old one's cleanup only forgets it.
	renamed := old
	renamed.Interface = "no-such-interface"
	m.Reconcile([]dyndnsItem{{instance: "guest", cfg: renamed}})
	eventually(t, "the old state removed", func() bool { return gone(file) })
	for _, d := range srv.deletes() {
		if d == "home.example.com. A" {
			t.Errorf("a record another client keeps was deleted: %v", srv.deletes())
		}
	}
}

func TestDyndnsPlace(t *testing.T) {
	a := fwconfig.DynDNS{Server: "192.0.2.53", Zone: "Example.com", TSIG: &fwconfig.TSIG{Name: "k1"}}
	b := fwconfig.DynDNS{Server: "192.0.2.53:53", Zone: "example.com.", TSIG: &fwconfig.TSIG{Name: "k2"}}
	if dyndnsPlace(a) != dyndnsPlace(b) {
		t.Errorf("%q != %q", dyndnsPlace(a), dyndnsPlace(b))
	}
	c := fwconfig.DynDNS{Provider: "cloudflare", Zone: "example.com", ProviderSettings: map[string]string{"api_token": "x"}}
	d := fwconfig.DynDNS{Provider: "cloudflare", Zone: "example.com", ProviderSettings: map[string]string{"api_token": "y"}}
	if dyndnsPlace(c) != dyndnsPlace(d) || dyndnsPlace(a) == dyndnsPlace(c) {
		t.Errorf("places %q %q %q", dyndnsPlace(a), dyndnsPlace(c), dyndnsPlace(d))
	}
}
