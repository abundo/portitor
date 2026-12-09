<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# VRRP

VRRP lets routers on one network share a gateway address.

- The **master** holds the address and answers for it.
- When it stops advertising, the **backup** with the highest priority takes over,
  within about three intervals.
- Address and MAC move together, so hosts keep their gateway.

Portitor runs VRRP with [FRR](https://frrouting.org). Supported: **VRRPv3** (RFC
5798, IPv4 and IPv6) and **VRRPv2** (RFC 3768, IPv4 only).

You set it up under *Network → Routing → VRRP*, in two tabs:

- **VRRP info**: what FRR has: master or backup, per VRRP and IP version.
- **VRRP config**: what you commit.

FRR must be installed on the firewall (`apt install frr frr-pythontools`), as for
BGP.

VRRP is for firewalls that aren't a [firewall cluster](cluster.md), or for sharing a gateway with
other routers. A firewall cluster shares its addresses itself, and refuses VRRP.

## A gateway shared by two firewalls

Two firewalls, `fw1` and `fw2`, are both on the LAN `192.168.1.0/24`, on their
interface `lan` with the addresses `192.168.1.2/24` and `192.168.1.3/24`. The hosts
should use `192.168.1.1` as their gateway.

1. On `fw1`, *New VRRP*: interface `lan`, *VRID* `1`, *IPv4 addresses* `192.168.1.1`, *Priority* `200`. Save and commit.
2. On `fw2`, the same, with *Priority* `100`. Save and commit.
3. *VRRP info* shows `fw1` as *Master* and `fw2` as *Backup*.
4. Give the hosts `192.168.1.1` as their gateway. With the DHCP server (*Services →
   DHCP*), set the prefix's *Gateway* to it on both firewalls; otherwise each firewall
   hands out its own address.

When `fw1` goes down, `fw2` becomes master within about three seconds (with the
default interval). When `fw1` comes back, it takes over again, as its priority is
higher, unless *Preempt* is off.

The VRID must be the same on all routers of the group, and unique on the network. It
sets the MAC address (`00:00:5e:00:01:<id>` IPv4, `00:00:5e:00:02:<id>` IPv6).

## Configuration

| Field | What |
|---|---|
| Interface | The interface (or link end) the VRRP is on: a physical interface, VLAN, bridge or link end. |
| VRID | 1-255, the same on every router of the group. An interface can have several VRRPs, with different VRIDs. |
| IPv4 addresses | The shared addresses, in a network of the interface (one of its static addresses' prefixes), and none of the firewall's own addresses. |
| IPv6 addresses | The same for IPv6 (VRRPv3 only): a link-local address (`fe80::1`) or one in a network of the interface. |
| Version | VRRPv3 (the default) or VRRPv2, for routers that only speak VRRPv2. VRRPv2 is IPv4 only. All routers of the group must use the same version. |
| Priority | 1-254 (default 100). The router with the highest priority is master; on a tie, the one with the highest interface address. |
| Advertisement interval | How often the master sends an advertisement, in milliseconds (default 1000): 10-40950, a multiple of 10; VRRPv2 takes whole seconds. The same on every router of the group. |
| Preempt | A router of higher priority takes over from the master (on by default). Off, the master keeps the address until it fails. |
| Enabled | Off, the VRRP is shut down: configured, but never master. |

A VRRP with both IPv4 and IPv6 addresses runs once per IP version, with the same
VRID; each elects its own master.

## How it works on the firewall

Interface names starting with `vrrp4-` or `vrrp6-` are reserved.

Rules that name the interface (or its zone) also match traffic to its VRRP
addresses. Write rules for the interface as usual.

The firewall lets VRRP advertisements (IP protocol 112) in and out on the interfaces
with VRRP by itself (*auto* rules); you write no rules for them.

A backup never answers ARP for the shared addresses.

A VRRP may be on an interface in a [VRF](vrf.md): its device is put in
the same VRF.

## Limits

- **Services on the shared address.** The DNS server listens on the interfaces'
  own addresses; the hosts reach it there, not on the shared address. Give the hosts
  the firewalls' own addresses as DNS servers.
- **DHCP on both firewalls.** Two DHCP servers on the same network hand out
  addresses from the same range without knowing of each other. Run the DHCP server on
  one of them, or give each a range of its own.
- **IPv6 router advertisements** name the interface's own link-local address as the
  router, not the shared one. Hosts learn every router that sends advertisements,
  and stop using one that disappears, which is IPv6's own redundancy; the shared
  IPv6 address helps hosts configured with a static gateway.
- **The firewall's state** (connection tracking, NAT) is not shared between the
  routers: connections through the master are cut when the backup takes over, and
  are made again.
