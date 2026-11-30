// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"strings"
	"testing"

	"github.com/abundo/portitor/internal/fwconfig"
)

// conntrackd leaves out the management addresses: the host's own, and the
// peer's when the peer is the management gateway, whose NAT on the active
// host has the same tuple as the standby's own entry.
func TestConntrackdIgnoresManagement(t *testing.T) {
	doc := fwconfig.SampleHA(fwconfig.SampleDocument())
	in := &doc.Instances[0]
	conf := ConntrackdConf(in)
	if !strings.Contains(conf, "\t\t\tIPv6_address fe80::2\n\t\t\tIPv4_address 192.0.2.1\n\t\t}") {
		t.Errorf("own management address not ignored:\n%s", conf)
	}
	if strings.Contains(conf, "192.0.2.126") {
		t.Errorf("a router gateway is ignored:\n%s", conf)
	}
	mgmt := in.HAInterface(fwconfig.HARoleManagement)
	mgmt.HAGateway, mgmt.HAGatewayPeer = "192.0.2.2", true
	if conf := ConntrackdConf(in); !strings.Contains(conf, "IPv4_address 192.0.2.1\n\t\t\tIPv4_address 192.0.2.2\n") {
		t.Errorf("peer gateway not ignored:\n%s", conf)
	}
}
