// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import (
	"strings"
	"testing"
	"time"
)

func TestIntegrity(t *testing.T) {
	for _, c := range []struct {
		in   *Integrity
		want time.Duration
	}{
		{nil, 5 * time.Minute},
		{&Integrity{}, 5 * time.Minute},
		{&Integrity{RenderedMinutes: 30}, 30 * time.Minute},
		{&Integrity{Off: true, RenderedMinutes: 30}, 0},
	} {
		if got := c.in.RenderedInterval(); got != c.want {
			t.Errorf("%+v: %v, want %v", c.in, got, c.want)
		}
	}
	d := SampleDocument()
	d.Integrity = &Integrity{RenderedMinutes: 10}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, m := range []int{-1, MaxIntegrityRenderedMinutes + 1} {
		d.Integrity = &Integrity{RenderedMinutes: m}
		if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "check interval") {
			t.Errorf("%d minutes: %v", m, err)
		}
	}
	if got := (&Integrity{PackageHours: 24}).PackageInterval(); got != 24*time.Hour {
		t.Errorf("package hours: %v", got)
	}
	if got := (*Integrity)(nil).PackageInterval(); got != 24*time.Hour {
		t.Errorf("default package interval: %v", got)
	}
	d.Integrity = &Integrity{PackageHours: MaxIntegrityPackageHours + 1}
	if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "package checks") {
		t.Errorf("package hours: %v", err)
	}
}
