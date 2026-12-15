// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package confcheck

import (
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/datastore"
)

func TestIpamRange(t *testing.T) {
	tr := tree(t, base)
	work := tr.Clone()
	for at, body := range map[string]string{
		"ipam/prefix":  `{"prefix": "10.0.0.0/24", "dhcp-enabled": true, "dhcp-range-start": "10.0.0.200", "dhcp-range-end": "10.0.0.250"}`,
		"ipam/range":   `{"name": "static", "start": "10.0.0.2", "end": "10.0.0.19"}`,
		"objects/host": `{"name": "web", "addresses": ["10.0.0.5"]}`,
	} {
		if err := work.EditJSON(path(at), datastore.EditCreate, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if errs := Check(work); len(errs) > 0 {
		t.Fatalf("base: %v", errs)
	}
	for what, c := range map[string]struct{ body, at, want string }{
		"IoT with DHCP":       {`{"name": "iot", "start": "10.0.0.20", "end": "10.0.0.39", "dhcp-enabled": true, "description": "IOT stuff"}`, "ipam/range", ""},
		"overlap":             {`{"name": "x", "start": "10.0.0.19", "end": "10.0.0.30"}`, "ipam/range", "overlaps range static"},
		"outside the prefix":  {`{"name": "x", "start": "10.0.0.250", "end": "10.0.1.5"}`, "ipam/range", "not inside a prefix"},
		"start after end":     {`{"name": "x", "start": "10.0.0.40", "end": "10.0.0.30"}`, "ipam/range", "after end"},
		"over the DHCP range": {`{"name": "x", "start": "10.0.0.190", "end": "10.0.0.210", "dhcp-enabled": true}`, "ipam/range", "DHCP range"},
		"a host's name":       {`{"name": "web", "start": "10.0.0.40", "end": "10.0.0.41"}`, "ipam/range", "a host is named"},
		"host named a range":  {`{"name": "static", "addresses": ["10.9.9.9"]}`, "objects/host", "IPAM range"},
		"rule names it":       {`{"id": 3, "chain": "forward", "src-addrs": ["static"]}`, "firewall/rules/rule", ""},
	} {
		err := edit(t, work, func(w *datastore.Tree) error {
			return w.EditJSON(path(c.at), datastore.EditCreate, []byte(c.body))
		})
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s refused: %v", what, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", what, err, c.want)
		}
	}

	// A virtual firewall's rule can't name the host's range: the leafref
	// is to its own IPAM.
	vf := work.Clone()
	if err := vf.EditJSON(path("virtual-firewall=lab/firewall/rules/rule"), datastore.EditCreate, []byte(`{"id": 3, "chain": "forward", "src-addrs": ["static"]}`)); err != nil {
		t.Fatal(err)
	}
	if errs := vf.Validate(); len(errs) == 0 {
		t.Error("a VF's rule names the host's range")
	}
}
