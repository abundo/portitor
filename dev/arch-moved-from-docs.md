<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Implementation notes moved out of the user guides

At 1.1.0 the user guides in `docs/` lost their implementation details. What was taken
out of a feature guide and isn't already in an `arch-*.md` file is kept here. Whole
guides that were replaced are `arch-cluster-guide.md`, `arch-gui-guide.md`,
`arch-appliance-guide.md` and `arch-deployments-guide.md`.

## docs/openvpn.md

- On the default virtual firewall (the host itself) OpenVPN runs as the
  distribution's `openvpn-server@portitor-udp.service` and
  `openvpn-server@portitor-tcp.service`, from `/etc/openvpn/server/`.
- On another virtual firewall it runs in the virtual firewall
  (`portitor-openvpn-udp@<name>.service`, `portitor-openvpn-tcp@<name>.service`).
- The password is checked by portitor-agent, which OpenVPN asks for each login
  through its management socket; no script runs. The agent reaches the directory
  servers from the firewall host.

## docs/bgp.md

## How it runs

The default virtual firewall (the host) runs the distribution's `frr.service` from
`/etc/frr` (`frr.conf`, `daemons`, `vtysh.conf`; files that were there before are
kept as `*.portitor-orig`). Every other virtual firewall runs
`portitor-frr@<name>.service`, with its files in
`/etc/portitor/instances/<name>/frr`, mounted as FRR's *pathspace*
`/etc/frr/<name>`. Its daemons keep the capability CAP_SYS_ADMIN, which FRR needs to
start, where the other daemons of a virtual firewall drop it.

A changed configuration is applied with FRR's `frr-reload.py`, which keeps the
sessions up; a change to the daemons FRR runs, or a reload that fails, restarts it.

*Static* in *Redistribute* means the static routes Portitor installs (in the kernel
routing table, so FRR sees them as kernel routes): FRR's `redistribute kernel`.

On the firewall, as root, `vtysh` (`vtysh -N <name>` for a virtual firewall) shows
everything FRR has: `show bgp summary`, `show bgp neighbors`, `show bgp ipv4
unicast`. *BGP info* leaves out the BGP table of an address family with more than
2000 routes (a full Internet table); vtysh shows it.

## docs/snmp.md

- On the **default virtual firewall** (the host itself) snmpd runs as the
  distribution's `snmpd.service`. Its config replaces `/etc/snmp/snmpd.conf` (the
  original is kept as `snmpd.conf.portitor-orig`).
- On **another virtual firewall** snmpd runs in the virtual firewall
  (`portitor-snmpd@<name>.service`), so it shows that virtual firewall's
  interfaces, addresses and routes. The system-wide values (load, memory, disks)
  are the host's.


## Moved from the user guides (2026-12)

Implementation notes taken out of `docs/` when the guides were shortened.

### From docs/vrf.md

Rules and interface zones name the interfaces in a VRF like any other. For a
packet that comes in on one, Linux gives the VRF device as the input interface
in the input and forward chains, and the interface itself as `meta sdifname`;
the firewall therefore matches those interfaces by `meta sdifname` there. A rule
whose incoming interfaces are some in VRFs and some not is rendered as two rules,
one for each kind, so it matches the same as one rule would. A VRRP device is
matched with its interface.

### From docs/vrf.md

Outgoing interfaces need nothing special: a packet routed by a VRF's table
leaves by the interface itself, which is what `oifname` sees. What the firewall
itself sends from a socket bound to a VRF passes the output chain twice, first
with the VRF device as its output interface (let through, untracked) and then
with the interface it leaves by, where the rules decide.

### From docs/policy-routing.md

The policy routes become an nftables chain in prerouting (after the NAT64
chain) that marks the packets of each: the first policy route `0x5100`, the
second `0x5101`, and so on. For each, the firewall adds a routing rule `fwmark
<mark> lookup <table>` and the policy route's default route in that table (6500
for the first, 6501 for the second...), both with protocol 99. The routes are
on the *Routing → Tables* page; on the firewall, `ip rule` and `ip route show
table all` list both. The forward chain clears the mark again once the packet
is routed, so the rate limits that shape traffic still mark it.


### From docs/vrrp.md

Each VRRP of each IP version gets a macvlan device on its interface, named
`vrrp4-<id>-<interface>` or `vrrp6-<id>-<interface>` (with a hash in place of a long
interface name), with the VRRP MAC address and the shared addresses. FRR turns
the device on while the firewall is master, and off (*protodown*) while it is
backup. A new device starts off, so a firewall never answers for the address before
FRR has decided it is master. Interface names starting with `vrrp4-` or `vrrp6-` are
reserved for these devices.

### From docs/vxlan.md

The firewall creates the VXLAN device (`ip link add ... type vxlan id <VNI> local
<address> dstport <port> dev <underlay>`) in the virtual firewall and
makes it again when the VNI, local address, port or underlay changes. Without
EVPN it learns from packets, and the firewall keeps one all-zero forwarding entry
per remote VTEP (`bridge fdb append 00:00:00:00:00:00 dev vx100 dst <remote>`),
removing the ones of VTEPs no longer listed. With EVPN the device and its bridge
port don't learn (`nolearning`, `learning off`), the bridge port suppresses ARP
and ND (`neigh_suppress on`), and the forwarding entries are zebra's.


### From docs/vxlan.md

The firewall makes, for each such VRF, a VXLAN device `l3vx-<VNI>` (not
learning) and a bridge `l3br-<VNI>` in the VRF with it as its port; the bridge's
MAC address is the router MAC the other VTEPs send to. These names may not be
used for interfaces. FRR gets `vrf <name>` / `vni <VNI>` and, in `router bgp
<AS> vrf <name>`, the L2VPN EVPN address family with `advertise ipv4 unicast`
(and IPv6), `rd` and `route-target`. VXLAN packets to the L3VNI's port are
accepted automatically (on the underlay, when given). The routes are shown with
`vtysh -N <virtual firewall> -c 'show bgp l2vpn evpn route type prefix'` and
`-c 'show evpn vni'`, and in the VRF's table under *Routing → Tables*.

### From docs/nat64.md

Jool translates in the kernel, before the firewall's forward rules would see a
packet. To get the rules applied anyway, each interface with 464XLAT has a **loop
device**, `n64-<interface>` (`n64-lan` for `lan`), and its own address from the IPv4
pool (`192.0.0.0` for the first, `192.0.0.1` for the next, in the order of the
interfaces' names). Interface names can't start with `n64-`.

### From docs/nat64.md

#### How it works (NAT64)

Each interface with 464XLAT gets a helper device `n64-<interface>`, so firewall
rules still apply to translated traffic. Interface names can't start with `n64-`.

A client on `lan` opening a connection to `64:ff9b::192.0.2.1`:

1. The IPv6 packet comes in on `lan`. The firewall marks it as `lan`'s (the
   `prerouting_nat64` chain).
2. Jool translates it to IPv4. The mark makes it use `lan`'s pool address as the
   source: `192.0.0.0 → 192.0.2.1`.
3. A routing rule sends what Jool sends from `192.0.0.0` to `n64-lan`, which hands
   every packet straight back to the firewall, as if it had come in on `n64-lan`.
4. The packet is forwarded like any other: the forward rules see it coming in on
   `n64-lan` (a rule naming `lan` matches it), the connection is counted under the
   rule, and the rule's shaper marks it.
5. It leaves on the WAN, where the NAT rules (or the masquerade of the default pool)
   give it the WAN's address, and the WAN's shaping queues it.

The reply comes in on the WAN. Undoing the NAT gives it the destination
`192.0.0.0` again, and Jool translates it back to IPv6 right away, before the
forward chain, so replies don't go round the loop. The `nat64_reply` chain gives
them what the forward chain would: the rule's rate limit, shaper mark and counter.
The reply leaves on `lan`, where the shaper queues it.

