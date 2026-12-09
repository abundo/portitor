<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# BFD

BFD (RFC 5880, 5881) detects within a fraction of a second that a directly connected
neighbour stopped forwarding. Both ends exchange small packets several times a
second. When a few are missed, routing reacts at once:

- a **static route** is withdrawn while its gateway is unreachable, so a route with a
  higher metric (or one learnt from BGP or OSPF) takes over;
- an **OSPF** neighbour is dropped without waiting for the dead interval (40 s by
  default);
- a **BGP** session goes down without waiting for the hold time (180 s by default).

Portitor runs BFD with [FRR](https://frrouting.org)'s `bfdd`, single hop (to
neighbours on the same network), in every virtual firewall with BFD on an interface.
FRR must be installed on the firewall (`apt install frr frr-pythontools`), as for
[BGP](bgp.md).

## Turning it on

BFD is turned on in two places, and runs only where both say so:

1. **On the interface**, under *Network → Routing → BFD*, tab *BFD config*: *New BFD
   interface*, with the interface and its timers. This is the switch: disable the row
   (or delete it) and nothing uses BFD on that interface any more.
2. **On what uses it**, with its *BFD* switch:
   - a static route (*Network → Routing → Static*): its gateway is watched;
   - an OSPF interface (*Network → Routing → OSPF*, tab *Interfaces*): the
     neighbours on it are watched;
   - a BGP neighbour or peer group (*Network → Routing → BGP*): the neighbour is
     watched. A peer group's switch counts for each of its neighbours.

- BFD on for a route, OSPF interface or BGP neighbour does nothing unless its
  interface has BFD.
- BGP neighbours that are not directly connected (loopback peering, multihop) get
  no BFD.

The other end must run BFD too: a session only comes up when both ends send.

## Timers

| Setting | Default | |
|---|---|---|
| Receive interval | 300 ms | How often the peer may send (10-60000 ms). |
| Transmit interval | 300 ms | How often this firewall sends, at the most (10-60000 ms). |
| Detect multiplier | 3 | How many packets may be lost before the peer is down (2-255). |
| Passive | off | Wait for the peer to start the session. |

A timer left empty on an interface takes the virtual firewall's *Default timers*,
at the top of the *BFD config* tab; left empty there too, the defaults above.

With the defaults, a lost neighbour is detected after 3 × 300 ms = 0.9 s. Shorter
intervals detect sooner, but a busy firewall or link may then drop a healthy
neighbour.

## Static routes with BFD

A static route with BFD is installed while the BFD session to its gateway is up,
and withdrawn while it is down.

- It needs a gateway.
- Its metric is the administrative distance (0-255; 0 means FRR's default, 1). The
  lowest distance wins.
- For a backup route, add an ordinary static route with a higher metric, or a second
  BFD route with a higher distance.

"Redistribute static" in BGP and OSPF includes the routes with BFD.

A static route with BFD in a [VRF](vrf.md) is FRR's in that VRF; its gateway's
interface must be in the same VRF. BGP, OSPF and IS-IS in a VRF use BFD as the
main table's do, and *BFD info* shows each session's VRF.

## The firewall rules

BFD's control packets (UDP port 3784) are let in and out on the interfaces with BFD
by auto rules, before your own rules, as for OSPF and BGP.

## BFD info

*BFD info* shows each session: peer, interface, state (**up**, **down**, **init**),
uptime, timers, and why it last went down. On the firewall: `portitor show bfd`.
