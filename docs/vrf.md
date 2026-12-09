<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# VRFs

A **VRF** (virtual routing and forwarding) gives some interfaces their own routing
table. Traffic arriving on them uses only that table. Two VRFs can have their own
default routes and overlapping networks.

Each virtual firewall has its own VRFs:
two virtual firewalls can each have a VRF called `blue` with table 10, and they
have nothing to do with each other.

A VRF and a virtual firewall solve different problems. A VRF keeps routing
apart but shares everything else: the rules, NAT, the connection table and the
firewall's own services. A virtual firewall keeps all of it apart.

## Settings

VRFs are made under *Routing → VRF*, *New VRF*:

- **Name**: such as `blue`. A Linux `vrf` device of that name is made in the
  virtual firewall, so it is at most 15 characters and not the name of an
  interface or interface zone. Renaming a VRF keeps its interfaces in it.
- **Table**: its routing table, 1 to 6399 (not 253 to 255, the kernel's own
  tables), unique in the virtual firewall.

A virtual firewall can have up to 127 VRFs.

Put an interface in a VRF with its **VRF** field under *Network → Interfaces* (*—*
is the main table).

- Any kind of interface can be in a VRF. A bridge member follows its bridge: put the
  bridge in the VRF.
- A VRF can't be deleted while interfaces, routes, BGP neighbours or peer groups are
  in it, or while it runs BGP, OSPF or IS-IS.

The interfaces keep their addresses, DHCP client and router advertisements: a
DHCP default route and the routes learned from router advertisements go in the
VRF's table.

## Choosing the VRF on a page

Once a VRF exists, routing pages get a **VRF** list at the top:

- *Routing → Tables*, *BGP*, *OSPF*, *IS-IS*: the main table or one VRF.
- *Neighbours*, *Connections*: also *All VRFs*, with a VRF column.

The choice stays as you move between pages.

## Routes

A static route (*Routing → Static*) goes in a VRF's table when its **VRF**
names the VRF, or when its interface is in one. A route in a VRF to an
interface outside it sends traffic out of the VRF (route leaking).

A WireGuard site peer's networks and a 6in4 tunnel's default route go in the
table of their interface's VRF.

A static route with **BFD** may be in a VRF too, when its gateway is reached
through an interface of the same VRF.

## Routing protocols

BGP, OSPF (v2 and v3) and IS-IS can run in each VRF. Choose the VRF at the top of
their page and configure them as for the main table. This is what PE–CE routing
needs: customer routes stay in the VRF.

- **BGP**: own settings, peer groups and neighbours per VRF.
  - A neighbour's interface, update source and peer group must be in its VRF.
  - The same address may be a neighbour in two VRFs.
  - EVPN sessions are the main table's. A VRF joins EVPN with an L3VNI (below).
- **OSPF** and **IS-IS**: own settings per VRF, on the VRF's interfaces only. An
  interface moved to another VRF takes its settings along.
- **Redistribute** in a VRF takes that VRF's connected networks, static routes
  and other protocols' routes.
- **BFD** works for the protocols of a VRF as for the main table's, on the
  interfaces with BFD (*Routing → BFD*). The BFD info shows each session's VRF.
- **VRRP** works on an interface in a VRF: the VRRP's device is put in
  the same VRF, so the virtual address answers there.

The routing objects (prefix lists, route maps and so on) are shared by all.

## L3VPN over EVPN/VXLAN

A VRF with an **L3VNI** is an L3VPN over the main table's EVPN sessions. See
[VXLAN and EVPN](vxlan.md#l3vpn-layer-3-vnis).

## Rules

Rules and interface zones name interfaces in a VRF like any other interface.

Outgoing interfaces need nothing special.

NAT matches the interfaces by name in prerouting and postrouting, where a packet
from a VRF's interface still has that interface.

## Connections

The VRFs of a virtual firewall share its connection table. *Connections* shows each
connection's VRF. Choose a VRF at the top to filter (*Main (no VRF)*: none). *Reset*
empties the whole table.

As the table is shared, two connections with the same addresses and ports in
two VRFs at the same time would be one; with overlapping networks, keep NAT
from making them the same.

## The firewall's own services

The firewall's own services run outside the VRFs, and answer on the VRFs'
interfaces too: DNS, the DHCP server, router advertisements, NTP, SNMP, SSH and
the GUI. For that the firewall sets, in a virtual firewall with VRFs:

- `tcp_l3mdev_accept` and `udp_l3mdev_accept`: sockets outside the VRFs accept
  what comes in on a VRF's interface;
- `ip_nonlocal_bind` (IPv4 and IPv6): a service may bind an address of a VRF's
  interface (named listens on each address of its interfaces);
- a routing rule per VRF address (`ip rule`, preference 1100), so the firewall's
  answers from that address (e.g. DNS) go back through the VRF.

So the DHCP server, DNS, NTP and SNMP can be turned on for interfaces in a VRF
like for any other (and their auto rules match them). What they fetch or ask
themselves (DNS resolving, NTP servers, DNS updates) goes through the main
table.

## Prefixes and addresses

Under Network → Hosts & prefixes, each VRF has its own prefix tree.

- Prefixes outside VRFs are directly under *Prefixes & IP addresses*. Each VRF's are
  under a *VRF <name>* node.
- The same prefix may be in several VRFs.
- A prefix's or address's form asks for its VRF. Right-click a VRF node to add to it.
- The next free address counts only its own VRF.

DHCP and router advertisements serve a prefix on the interface in the same VRF that
has an address in it. A virtual firewall has one DHCP server, so a prefix can be
served in one place only.

In the CLI and the API a VRF's prefixes and addresses are its own IPAM's:
`ipam vrf red prefix 10.0.0.0/24`, `ipam/vrf=red/prefix=10.0.0.0%2F24`.
Renaming a VRF keeps them; deleting it deletes them.

## VPN

A WireGuard interface can be in a VRF: its peers' networks go in the VRF's table,
while the encrypted packets use the main table.

Not supported:

- a WireGuard endpoint reached only through a VRF
- a 6in4 tunnel over a VRF

## Limits

- 464XLAT (NAT64) is not supported on an interface in a VRF.
- EVPN's sessions are the main table's BGP's; a VRF takes part with its L3VNI.
- Rules can't name a VRF itself; name its interfaces, or an interface zone of
  them.
