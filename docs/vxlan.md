<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# VXLAN and EVPN

A **VXLAN** carries ethernet inside UDP (port 4789) between VTEPs (VXLAN tunnel
endpoints), so one layer 2 segment can stretch over a routed network. Each
segment has a **VNI**, a number the same on every VTEP of it.

A VXLAN is an interface of kind *VXLAN* (*Network → Interfaces*). Use it in rules,
zones and bridges like any other interface. To join a LAN to the segment, bridge the
LAN port and the VXLAN.

The VTEPs are found one of two ways:

- **Static**: each VXLAN lists the other VTEPs (*Remote VTEPs*). Broadcasts and
  frames to unknown MAC addresses are sent to every one of them, and the VXLAN
  learns the MAC addresses behind each VTEP from the packets it receives.
- **EVPN**: BGP tells the VTEPs about each other and about the MAC (and IP)
  addresses behind them, in the L2VPN EVPN address family (RFC 7432, 8365). No
  list to keep up to date, and less flooding: the bridge answers ARP and
  neighbour discovery for the remote hosts itself.

## Settings

Under *Network → Interfaces*, *New interface*, kind *VXLAN*:

- **Name**: the interface name, such as `vx100`.
- **VNI**: 1 to 16777215; unique in the virtual firewall.
- **Local address**: the firewall's VTEP address, the source of the VXLAN
  packets. An address of the virtual firewall, often a loopback interface's so
  it stays up when a link goes down. EVPN needs it, and so do IPv6 remotes.
- **Underlay interface**: the interface the VXLAN packets leave by, and the only
  one they are accepted on. Empty: as the routing table says, accepted on any.
- **UDP port**: 0 is 4789. Linux's old default was 8472.
- **Remote VTEPs**: the other VTEPs' addresses, of one IP version. With EVPN, the
  VTEPs allowed to send to this one (empty: any).
- **MTU**: VXLAN adds 50 bytes (70 over IPv6). 0 leaves the kernel's default:
  the underlay interface's MTU less that, or 1450 without one. To carry
  1500-byte frames the underlay needs an MTU of 1550 or more.

VXLAN packets from the remote VTEPs are accepted automatically (from anyone with EVPN
and no remotes), on the underlay when set. VXLAN has no encryption or authentication:
use a trusted network, or make a WireGuard interface the underlay.

## Static VTEPs

1. On each firewall, make a VXLAN with the same VNI, its own **Local address**
   and the others' addresses as **Remote VTEPs**.
2. Make a bridge with the VXLAN and the LAN port as members, and give the bridge
   the LAN's address if the firewall routes for it.
3. Commit.

## EVPN

EVPN runs in FRR's BGP (see [BGP](bgp.md)).

1. Make the VXLAN on each firewall as above, but with the **Local address** set
   and no remotes needed, and put it in a bridge (EVPN requires that).
2. Under *Routing → BGP*, turn on **EVPN** in the settings: the firewall
   advertises the VNIs of its VXLANs (`advertise-all-vni`).
3. On each neighbour (or peer group) to exchange EVPN routes with, turn on
   **Activate** under *L2VPN EVPN*. The neighbours are usually iBGP, often
   between the loopback addresses (with *Update source*) or through a route
   reflector (*Route reflector client* under *L2VPN EVPN*).
4. The other VTEPs' addresses must be reachable: announce the local addresses in
   IPv4 or IPv6 unicast, or with OSPF.
5. Commit.

BGP then announces the VTEP (type 3) and the MAC and IP addresses on the bridge
(type 2). To see them: `vtysh -N <virtual firewall> -c 'show evpn vni'` and
`-c 'show bgp l2vpn evpn'` (no `-N` for the default virtual firewall).

- Hosts on one VNI reach each other through the VXLAN.
- Traffic between VNIs, or out of the segment, is routed by the firewall's bridge
  interfaces.
- EVPN sessions belong to the main table's BGP. A [VRF](vrf.md) joins with a layer 3
  VNI (below).

## L3VPN (layer 3 VNIs)

A VRF can be an L3VPN over EVPN (type 5 routes, RFC 9136, symmetric IRB). Its routes
go to the other VTEPs, and theirs come into its table through VXLAN. All VRFs of one
L3VPN share the VNI and route targets.

1. Set up EVPN in the main table as above: BGP with **EVPN** on and the
   neighbours that activate *L2VPN EVPN*. No layer 2 VNI is needed.
2. Under *Routing → VRF*, edit the VRF. Set the **L3VNI** (unique in the virtual
   firewall) and **Local VTEP address**. Optionally set **Underlay interface** and
   **UDP port**.
3. Choose what to advertise (**IPv4**, **IPv6**). Set **Route distinguisher** and
   **Import**/**Export route targets** (ASN:NN or IPv4:NN) if the defaults don't suit
   the other end. Defaults: RD from the router id, route targets AS:VNI. Set the
   route targets when the VRF's AS differs from the main table's.
4. The VRF advertises:
   - with BGP on in the VRF: its networks, redistribution and neighbours' routes
     (PE–CE);
   - without: its connected networks and static routes.
5. Commit.

- Interface names starting with `l3vx-` and `l3br-` are reserved.
- VXLAN packets to the L3VNI's port are accepted automatically.
- Show the routes with `vtysh -N <virtual firewall> -c 'show bgp l2vpn evpn route type prefix'`
  and `-c 'show evpn vni'`, or under *Routing → Tables* in the VRF.

Put a layer 2 VNI's bridge in a VRF with an L3VNI to route the segment's hosts in that
VRF.

## How it runs

Without EVPN the VXLAN learns from packets. With EVPN, FRR manages forwarding.