// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package agent

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCarrierCame(t *testing.T) {
	lower := uint32(unix.IFF_UP | unix.IFF_LOWER_UP)
	for _, tc := range []struct {
		name      string
		known, up bool
		flags     uint32
		want      bool
	}{
		{"down to up", true, false, lower, true},
		{"still up", true, true, lower, false},
		{"up without carrier", true, false, unix.IFF_UP, false},
		{"going down", true, true, unix.IFF_UP, false},
		{"appears with carrier", false, false, lower, true},
		{"appears without", false, false, 0, false},
	} {
		if got := carrierCame(tc.known, tc.up, tc.flags); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCarrierWent(t *testing.T) {
	lower := uint32(unix.IFF_UP | unix.IFF_LOWER_UP)
	for _, tc := range []struct {
		name      string
		known, up bool
		flags     uint32
		want      bool
	}{
		{"up to down", true, true, unix.IFF_UP, true},
		{"admin down", true, true, 0, true},
		{"still up", true, true, lower, false},
		{"still down", true, false, unix.IFF_UP, false},
		{"appears without", false, false, 0, false},
	} {
		if got := carrierWent(tc.known, tc.up, tc.flags); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A carrier lost cancels the exchange in progress with errNoCarrier, and
// only that one: the next exchange runs until the carrier goes again.
func TestCarrierGateCancels(t *testing.T) {
	g := newCarrierGate("", "eth-test")
	ctx, done := g.exchangeCtx(context.Background())
	defer done()
	g.carrierLost()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("exchange not cancelled")
	}
	if !lostByCarrier(ctx) {
		t.Fatalf("cause %v, want errNoCarrier", context.Cause(ctx))
	}
	next, done2 := g.exchangeCtx(context.Background())
	if next.Err() != nil {
		t.Fatal("next exchange cancelled by the old loss")
	}
	done2()
	if lostByCarrier(next) {
		t.Fatal("an exchange ended normally counts as carrier lost")
	}
}
