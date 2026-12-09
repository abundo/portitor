<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# NAT64 and 464XLAT

With NAT64, clients that have only IPv6 can still reach IPv4 hosts. A NAT64 gateway
translates IPv6 packets sent to the **NAT64 prefix** (usually the well-known
`64:ff9b::/96`) to IPv4: the IPv4 address `192.0.2.1` is reached as
`64:ff9b::192.0.2.1`. Clients find those addresses in one of two ways:

- **DNS64**: the DNS server answers a name that has only IPv4 addresses with IPv6
  addresses in the prefix. This works for any client, but only for names, and not
  for programs that use IPv4 literals.
- **464XLAT** (RFC 6877): the client's own translator (CLAT; Android, iOS, macOS)
  sends IPv4 as IPv6 to the prefix. It learns the prefix from router advertisements
  (PREF64, RFC 8781).

Portitor can be the NAT64 gateway itself, with [Jool](https://nicmx.github.io/Jool/),
in every virtual firewall that has it turned on, or announce the prefix of another
router that does it.

## Settings

Under *Network → NAT64*, tab *NAT64 config*, per virtual firewall:

- **NAT64 prefix**: `64:ff9b::/96`, or a network-specific prefix of length 32, 40,
  48, 56, 64 or 96. Use a network-specific one if the clients must reach IPv4
  hosts with private addresses: RFC 6052 keeps those out of the well-known prefix.
- **Translate here**: Jool translates the prefix on this firewall. Off, another
  router is the gateway and must have a route to it.
- **IPv4 pool**: internal source addresses for translated packets, one per 464XLAT
  interface. Packets then leave through the NAT rules like any IPv4 client.
  - Empty: `192.0.0.0/29` (RFC 7335), masqueraded automatically, up to 8 interfaces.
  - Your own (e.g. a `/24` of `198.18.0.0/15`): must not overlap the firewall's
    addresses, routes or WAN DHCP. Needs your own masquerade NAT rule.
- **DNS64**: the DNS server synthesizes the IPv6 addresses.

Under *Network → Interfaces*, per interface:

- **464XLAT**: router advertisements announce the prefix (PREF64), and DHCPv4 sends
  option 108 (IPv6-only preferred, RFC 8925), so CLAT clients drop IPv4. Needs router
  advertisements on (under DHCP).

Only packets that come in on an interface with 464XLAT are translated: packets to
the prefix from any other interface are dropped.

## Rules, NAT and shaping

Translated traffic is filtered, NATed, counted and shaped like any IPv4 traffic. A
rule naming a 464XLAT interface (or its zone) also matches its NAT64 traffic: `lan →
wan` covers `lan`'s IPv6-only clients too. No extra rule is needed.

Two things differ from ordinary IPv4 clients, because the translated packets get the
interface's pool address as their source:

- A rule that matches the clients' IPv4 source addresses doesn't match their NAT64
  traffic. Match the interface, or the IPv6 clients' addresses with an IPv6 rule.
- A rate limit per source address counts all of an interface's NAT64 clients as one.

## Status and troubleshooting

The *NAT64 info* tab shows the sessions and Jool's counters. For more, on the
firewall as root (for a virtual firewall other than the host, with
`ip netns exec fw-<name>` in front):

- `jool -i portitor pool4 display --icmp` (or `--tcp`, `--udp`): one entry per
  interface with 464XLAT, with its mark and pool address. Empty means Jool sends
  translated packets straight out with the WAN's address, past the rules and
  shapers; a commit makes Jool's instance again.
- `jool -i portitor session display --numeric --tcp`: the clients' sessions and the
  pool address each one got.
- `ip rule` and `ip route show table all proto 99`: a rule `from <pool address> iif
  lo` per loop device, and its table with the default route to `n64-<interface>`.
- `ip -br link | grep n64-`: the loop devices, which must be up.
- `nft list chain inet firewall prerouting_nat64` and `nft list chain inet firewall
  nat64_reply`: the marks, and what the replies get.
- `tcpdump -ni n64-lan`: the translated packets going round the loop.

## Requirements

Jool is a kernel module, built by DKMS: the installer and the Portitor update
install `jool-dkms`, `jool-tools` and the kernel headers. With Secure Boot, the
module must be signed with a key enrolled with `mokutil`, or it won't load.

A firewall that has rebooted, or a virtual firewall that is made again,
gets its Jool instance back at the next commit or start of the firewall.
