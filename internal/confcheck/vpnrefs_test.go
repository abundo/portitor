// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"slices"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/datastore"
)

func TestVPNRefs(t *testing.T) {
	tr := tree(t, `{"portitor:hostname": "host",
		"portitor:aaa": {"user": [{"username": "alice", "role": "viewer"}], "role": [{"name": "sales"}]},
		"portitor:firewall": {"rules": {"rule": [{"id": 1, "chain": "forward", "action": "accept", "src-addrs": ["user:alice", "role:sales"], "dst-addrs": ["role:sales"]}]}}}`)
	rule := func(w *datastore.Tree) *datastore.Node { return w.Root.EntryAt("firewall/rules/rule", []string{"1"}) }

	err := edit(t, tr, func(w *datastore.Tree) error {
		return w.EditJSON(path("firewall/rules/rule"), datastore.EditCreate, []byte(`{"id": 2, "chain": "input", "src-addrs": ["role:nope"]}`))
	})
	if err == nil || !strings.Contains(err.Error(), "no role nope") {
		t.Errorf("unknown role: %v", err)
	}
	// A user need not exist (a directory user is copied in at login).
	if err := edit(t, tr, func(w *datastore.Tree) error {
		return w.EditJSON(path("firewall/rules/rule"), datastore.EditCreate, []byte(`{"id": 3, "chain": "input", "src-addrs": ["user:someone"]}`))
	}); err != nil {
		t.Errorf("unknown user: %v", err)
	}
	// Deleting a role a rule names adds a problem, which a save refuses.
	gone := tr.Clone()
	if err := gone.Delete(path("aaa/role=sales")); err != nil {
		t.Fatal(err)
	}
	if errs := Check(gone); len(errs) == 0 || !strings.Contains(errs[0].Error(), "no role sales") {
		t.Errorf("deleted a role in use: %v", errs)
	}

	// Renames follow.
	work := tr.Clone()
	if err := work.Rename(path("aaa/role=sales"), []string{"sellers"}); err != nil {
		t.Fatal(err)
	}
	if err := work.Rename(path("aaa/user=alice"), []string{"alicia"}); err != nil {
		t.Fatal(err)
	}
	if err := Normalize(tr, work, datastore.ChangedEntries(tr, work)); err != nil {
		t.Fatal(err)
	}
	r := rule(work)
	if got := r.LeafLists["src-addrs"]; !slices.Equal(got, []string{"user:alicia", "role:sellers"}) {
		t.Errorf("src-addrs %v", got)
	}
	if got := r.LeafLists["dst-addrs"]; !slices.Equal(got, []string{"role:sellers"}) {
		t.Errorf("dst-addrs %v", got)
	}
	if errs := CheckEntries(work, datastore.ChangedEntries(tr, work)); len(errs) > 0 {
		t.Errorf("after the renames: %v", errs)
	}
}
