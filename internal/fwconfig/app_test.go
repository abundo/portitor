// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import (
	"slices"
	"strings"
	"testing"
)

// withApps is the sample with its first forward accept rule matching TLS.
func withApps(t *testing.T) (Document, func(d *Document) *Rule) {
	t.Helper()
	d := SampleDocument()
	idx := -1
	for i, r := range d.Instances[0].Rules {
		if r.Chain == ChainForward && r.Action == ActionAccept && r.ID != 0 && r.Kind == "" && r.SynProxy == nil {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatal("no forward accept rule in the sample")
	}
	d.Instances[0].Rules[idx].Applications = []string{"tls"}
	d.Instances[0].Rules[idx].Services = nil
	return d, func(d *Document) *Rule { return &d.Instances[0].Rules[idx] }
}

func TestValidateApps(t *testing.T) {
	d, _ := withApps(t)
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if !d.Instances[0].HasApps() || d.Instances[1].HasApps() {
		t.Error("HasApps")
	}
	cases := []struct {
		name   string
		mutate func(d *Document, r *Rule)
		want   string
	}{
		{"unknown app", func(d *Document, r *Rule) { r.Applications = []string{"gopher"} }, "unknown application"},
		{"twice", func(d *Document, r *Rule) { r.Applications = []string{"tls", "tls"} }, "twice"},
		{"drop", func(d *Document, r *Rule) { r.Action = ActionDrop }, "for input and forward accept rules"},
		{"no id", func(d *Document, r *Rule) { r.ID = 0 }, "for input and forward accept rules"},
		{"on-unknown", func(d *Document, r *Rule) { r.OnUnknown = "maybe" }, "invalid \"if not identified\""},
		{"on-unknown alone", func(d *Document, r *Rule) { r.Applications = nil; r.OnUnknown = OnUnknownAccept }, "is for a rule with applications"},
		{"icmp", func(d *Document, r *Rule) { r.Services = []ServiceMatch{{Protocol: ProtoICMP}} }, "TCP and UDP services alone"},
		{"id", func(d *Document, r *Rule) { r.ID = MaxRuleID + 1 }, "above"},
		{"comment", func(d *Document, r *Rule) {
			d.Instances[0].Rules = append(d.Instances[0].Rules, Rule{Chain: ChainForward, Kind: RuleKindComment, Applications: []string{"tls"}})
		}, "a comment has only"},
	}
	for _, c := range cases {
		d, rule := withApps(t)
		c.mutate(&d, rule(&d))
		err := d.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func TestAppNumbers(t *testing.T) {
	if len(Applications) >= AppUnknownNumber {
		t.Fatal("too many applications for 6 bits")
	}
	for i, a := range Applications {
		if AppNumber(a) != i+1 || AppName(i+1) != a {
			t.Errorf("%s: number %d", a, AppNumber(a))
		}
	}
	if AppNumber(AppUnknown) != AppUnknownNumber || AppName(AppUnknownNumber) != AppUnknown || AppName(0) != "" {
		t.Error("unknown")
	}
	r := Rule{Applications: []string{"ssh", "tls"}, OnUnknown: OnUnknownAccept}
	if got := r.AppAllowed(); !slices.Equal(got, []int{1, 5, AppUnknownNumber}) {
		t.Errorf("AppAllowed %v", got)
	}
}
