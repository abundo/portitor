// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package datastore

import (
	"context"
	"errors"
	"testing"

	"github.com/abundo/portitor/internal/schema"
)

// Guard refuses edits and a discard; EditRaw passes it.
func TestStoreGuard(t *testing.T) {
	ctx := context.Background()
	root := schema.MustLoad()
	s := NewStore(root, &memBackend{running: New(root)}, t.TempDir())
	set := func(tr *Tree) error { return tr.Set(Path{{Name: "hostname"}}, "fw2") }
	must(t, s.Edit(ctx, "", set))

	frozen := errors.New("frozen")
	var calls int
	s.Guard = func(before, after *Tree) error { calls++; return frozen }
	if err := s.Edit(ctx, "", func(tr *Tree) error { return tr.Set(Path{{Name: "hostname"}}, "fw3") }); !errors.Is(err, frozen) {
		t.Fatalf("Edit: %v", err)
	}
	if err := s.Discard(ctx, ""); !errors.Is(err, frozen) {
		t.Fatalf("Discard: %v", err)
	}
	if c, _ := s.Candidate(ctx); c.Root.Leaf("hostname") != "fw2" {
		t.Errorf("the candidate changed: %s", c.Root.Leaf("hostname"))
	}
	must(t, s.EditRaw(ctx, func(tr *Tree) error { return tr.Set(Path{{Name: "hostname"}}, "fw4") }))
	if calls != 2 {
		t.Errorf("guard called %d times, want 2", calls)
	}
}
