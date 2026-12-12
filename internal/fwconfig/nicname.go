// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package fwconfig

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
)

// A physical NIC's name of the administrator's choosing (wan, lan, mgmt)
// is given by udev at boot, from a .link file matched by the NIC's MAC
// address (dev/design-nic-names.md). These are the rules for such a name,
// shared by the agent (which writes the files), portitor-config (the
// firewall's rename-nic action) and portitor-setup.

// kernelStyleRe matches the names the kernel and udev's naming policies
// give: a NIC named so could clash with one the kernel names later, or two
// names could swap at a boot.
var kernelStyleRe = regexp.MustCompile(`^((eth|wlan|usb)[0-9]+|(en|wl|ww|ib|sl)[opsxPvbaiud][0-9a-f].*)$`)

// IsKernelStyleName reports whether name looks like one the kernel or
// udev gives (eth0, ens18, enp1s0, wlp2s0).
func IsKernelStyleName(name string) bool { return kernelStyleRe.MatchString(name) }

// CheckNICName is "" when name may be given to a physical NIC by its
// .link file, else what is wrong with it. The configuration's interface
// names of before (ens18) stay valid: this is checked on a rename only.
func CheckNICName(name string) string {
	switch {
	case !ifnameRe.MatchString(name):
		return fmt.Sprintf("a NIC name is 1-15 letters, digits, '.', '_' or '-', starting with a letter or digit")
	case name == "lo":
		return "lo is the loopback device"
	case IsKernelStyleName(name):
		return name + " looks like a name the kernel gives; choose another (wan, lan, mgmt)"
	case strings.HasPrefix(name, IFBPrefix), strings.HasPrefix(name, NAT64DevicePrefix),
		strings.HasPrefix(name, OpenVPNDevicePrefix), strings.HasPrefix(name, HASyncPrefix),
		isVRRPDeviceName(name), IsL3VNIName(name):
		return "that prefix is for the firewall's own devices"
	}
	return ""
}

// NormalizeMAC is a MAC address in lower case with colons, or an error.
func NormalizeMAC(s string) (string, error) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("%q is not an Ethernet MAC address", s)
	}
	return hw.String(), nil
}

// NICName is one physical NIC's name, by its MAC address: the agent's
// <state_dir>/nic-names.json, rendered as a .link file
// (render.NICLinkFile) when Name is set. Names are the other names the
// configuration may give the NIC (a rename's new name, and the one before
// it, for a rollback): at an apply the agent makes the one the document
// uses its Name, and renames the NIC to it.
type NICName struct {
	MAC   string   `json:"mac"`
	Name  string   `json:"name,omitempty"`
	Names []string `json:"names,omitempty"`
}

// ValidIfaceName reports whether name is a Linux interface name the
// configuration takes.
func ValidIfaceName(name string) bool { return ifnameRe.MatchString(name) }

// Has reports whether name is one of the NIC's names.
func (n NICName) Has(name string) bool { return n.Name == name || slices.Contains(n.Names, name) }
