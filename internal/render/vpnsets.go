// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/abundo/portitor/internal/fwconfig"
)

// A rule's VPN user or role reference (fwconfig.VPNRef) is a set per IP
// version, filled by an include of its elements file (Paths.VPNSetFile),
// which the agent writes from the live VPN sessions, so the ruleset stays
// a function of the document.

var vpnKeyRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)

// VPNSetKey names a VPN reference's sets and file: "U_" or "R_" and the
// name, or "U"/"R" and a hash of a name nft would not take. Upper case, so
// never an IP list's (IPListKey), and never an address set's ("A") or an
// auto set's ("AUTO_").
func VPNSetKey(ref string) string {
	kind, name, _ := fwconfig.VPNRef(ref)
	p := "U"
	if kind == "role" {
		p = "R"
	}
	if vpnKeyRe.MatchString(name) {
		return p + "_" + name
	}
	sum := sha256.Sum256([]byte(name))
	return p + hex.EncodeToString(sum[:12])
}

// VPNSetName is the nftables set holding one IP version of a VPN
// reference's addresses.
func VPNSetName(ref, family string) string {
	if family == "ipv6" {
		return VPNSetKey(ref) + "_v6"
	}
	return VPNSetKey(ref) + "_v4"
}

// VPNSetFile holds the nft commands that fill a VPN reference's sets (see
// VPNSetElements). The agent writes it; rulesets include it.
func (p Paths) VPNSetFile(ref string) string {
	return filepath.Join(p.StateDir, "vpnsets", VPNSetKey(ref)+".nft")
}

// VPNSetElements renders the commands adding addrs to a VPN reference's
// two sets.
func VPNSetElements(ref string, addrs []netip.Addr) string {
	var v4, v6 []string
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	b := &strings.Builder{}
	fmt.Fprintf(b, "# %s: %d IPv4 and %d IPv6 addresses. Written by portitor-agent.\n", strings.Map(noControl, ref), len(v4), len(v6))
	if len(v4) > 0 {
		fmt.Fprintf(b, "add element inet %s %s { %s }\n", TableName, VPNSetName(ref, "ipv4"), strings.Join(v4, ", "))
	}
	if len(v6) > 0 {
		fmt.Fprintf(b, "add element inet %s %s { %s }\n", TableName, VPNSetName(ref, "ipv6"), strings.Join(v6, ", "))
	}
	return b.String()
}

func noControl(r rune) rune {
	if r < 0x20 || r == 0x7f {
		return -1
	}
	return r
}

// VPNSetReload renders an nft transaction that replaces the elements of a
// VPN reference's sets with the contents of its elements file.
func VPNSetReload(ref string, paths Paths) string {
	return fmt.Sprintf("flush set inet %s %s\nflush set inet %s %s\ninclude %q\n",
		TableName, VPNSetName(ref, "ipv4"), TableName, VPNSetName(ref, "ipv6"), paths.VPNSetFile(ref))
}
