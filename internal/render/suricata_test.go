// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"fmt"
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/fwconfig"
)

func TestSuricataConf(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	in.IDS = &fwconfig.IDS{}
	doc.IDSRuleset = &fwconfig.IDSRuleset{URL: fwconfig.DefaultIDSRulesetURL}
	p := DefaultPaths()
	conf := SuricataConf(in, p)
	if !Generated([]byte(conf)) || !strings.Contains(conf, "\n%YAML 1.1\n---\n") {
		t.Errorf("no YAML directive first:\n%s", conf)
	}
	for _, want := range []string{
		// The interfaces' prefixes, without link-local ones.
		`HOME_NET: "[192.168.1.0/24,fd00:1::/64,192.168.20.0/24,10.99.0.0/24`,
		"default-rule-path: " + p.IDSRulesDir() + "\nrule-files:\n  - suricata.rules\n",
		"filetype: syslog\n      facility: local5\n",
		"host-mode: sniffer-only\n",
		"stream:\n  checksum-validation: no\n",
		"lua:\n    allow-rules: no\n",
		"allow-write: no\n    allow-absolute-filenames: no\n",
		"nflog:\n  - group: 65\n    buffer-size: 32768\n    max-size: 65535\n    qthreshold: 1\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "drop") || strings.Contains(conf, "copy-mode") || strings.Contains(conf, "af-packet") {
		t.Errorf("IDS mode must not copy or drop:\n%s", conf)
	}

	in.IDS.HomeNet = []string{"10.1.2.3/8"}
	if conf := SuricataConf(in, p); !strings.Contains(conf, `HOME_NET: "[10.0.0.0/8]"`) {
		t.Errorf("home net not masked:\n%s", conf)
	}

	// Rendered for the instance alone, at its path.
	b, err := Render(doc, Options{Paths: p})
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for _, f := range b.Files {
		if strings.HasSuffix(f.Path, "suricata.yaml") {
			found++
			if f.Path != p.Files(in).Suricata {
				t.Errorf("path %s", f.Path)
			}
		}
	}
	if found != 1 {
		t.Errorf("%d suricata.yaml rendered", found)
	}
}

// The inspected rules' connections are copied to the IDS: the first packet
// by the rule, the rest before the established ones are accepted.
func TestIDSCopy(t *testing.T) {
	doc := fwconfig.SampleDocument()
	in := &doc.Instances[0]
	// An accept rule of input or forward the ruleset has.
	plain := Nftables(in, nil, DefaultPaths())
	var id uint32
	for i := range in.Rules {
		if r := &in.Rules[i]; r.Chain != fwconfig.ChainOutput && r.ID != 0 && r.SynProxy == nil &&
			strings.Contains(plain, fmt.Sprintf("ct mark set %d accept", r.ID)) {
			r.IDS, id = true, r.ID
			break
		}
	}
	if id == 0 {
		t.Fatal("no accept rule in the sample")
	}
	nft := Nftables(in, nil, DefaultPaths())
	copyLine := fmt.Sprintf("ct mark and 0x00ffffff %d log group 65 comment \"ids\"\n\t\tct state established,related accept\n", id)
	if strings.Count(nft, copyLine) != 3 {
		t.Errorf("want the copy before established in input, forward and output:\n%s", nft)
	}
	if !strings.Contains(nft, fmt.Sprintf("ct mark set %d log group 65 accept", id)) {
		t.Errorf("the rule doesn't copy its first packet:\n%s", nft)
	}
	// Without the IDS, nothing is copied.
	in.IDS = nil
	if strings.Contains(Nftables(in, nil, DefaultPaths()), "group 65") {
		t.Error("copies without an IDS")
	}
}

func TestIDSHomeNetFallback(t *testing.T) {
	in := &fwconfig.Instance{Name: "x", IDS: &fwconfig.IDS{},
		Interfaces: []fwconfig.Interface{{Name: "eth0", Addresses: []string{"fe80::1/64"}}}}
	if got := strings.Join(IDSHomeNet(in), ","); got != "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7" {
		t.Errorf("got %s", got)
	}
}
