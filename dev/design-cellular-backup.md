<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Design: cellular uplink and routed backup (OSPF over tunnels)

Status: proposal, 2026-12-10. Nothing is built. The decisions (D1-D7, at the end)
are open. Items marked *(verify)* still have to be tried in the lab.

## Goal

A 4G/5G modem as a second uplink, so that:

- a site whose fiber goes down keeps working over cellular, and comes back to
  fiber by itself;
- the switch takes seconds, is decided by a routing protocol (OSPF, with BFD) and
  not by scripts, and shows in the routing state the way any other route does;
- the modem is a Portitor interface: configured in the tree, run by the agent,
  shown in the state, raising events.

The modem can also be the only uplink (a mobile site). That falls out of the same
interface kind.

Not goals for now: a cold-standby modem (one that connects only after a failure),
modems in a firewall cluster (see HA), and SMS. SMS uses the same modem, but it is
a notification target and gets a design of its own (see "SMS, later").

## The basic problem: a carrier doesn't speak OSPF

OSPF needs a neighbour on each link. Neither the fiber ISP nor the mobile carrier
will be one: both hand out an address and a gateway, and the cellular address is
usually behind carrier NAT (CGNAT). So the routing protocol can't run on the
uplinks themselves. It runs on **tunnels over them**, to a router we control: the
**hub**.

```
                 fiber (wan0) ── wg-fiber ──┐
  site Portitor                             ├── hub (Portitor or any FRR router) ── internet
                 cellular (wwan0) ─ wg-lte ─┘
```

- Two WireGuard tunnels from the site to the hub, one pinned to each uplink (see
  "Pinning a tunnel to its uplink": this is the one new mechanism the routing
  needs).
- OSPF on both tunnels. `wg-fiber` has cost 10, `wg-lte` cost 1000.
- BFD on `wg-fiber` alone, so a dead fiber is noticed in about a second, not after
  OSPF's 40 s dead interval.
- The hub announces a default route (`default-information originate`), and the
  site announces its LAN prefixes. The hub NATs the site's traffic out to the
  internet, or routes it on if the site has its own public prefix.

When the fiber goes, BFD takes `wg-fiber`'s adjacency down, and OSPF moves the
default route, both ways, to `wg-lte`, which has been up all along. When the fiber
comes back, the adjacency comes back and the cheaper path wins again.

Almost all of this exists already: WireGuard interfaces, OSPF per interface with a
cost, BFD per interface and on OSPF interfaces, interface zones. What's new is the
modem interface kind and the pinning.

### Why a hub, and what it costs

| | Hub egress (mode A, this design) | Local breakout (mode B, later) |
|---|---|---|
| Internet traffic | through the hub | straight out of the fiber; through the hub only on cellular |
| Public address | the hub's, **the same before and after a failover** | changes with the uplink |
| Connections across a failover | survive (no NAT at the site, the hub's NAT state stays) | broken (the new path NATs to another address) |
| Inbound services (port forwards) | at the hub's address, on either uplink | only while on fiber, unless the carrier gives a public address |
| Cost | a hub (a VPS will do), hub bandwidth, a few ms of latency | needs failure detection beyond the ISP's gateway (see mode B) |

Mode A is the one that's cleanly a routing problem, so it comes first. Mode B is
phase 4.

When neither tunnel is up, the site falls back on what the uplinks give it: the
fiber's DHCP default route stays in the main table at metric 100
(`agent.DHCPRouteMetric`), and zebra installs OSPF routes at metric 20. So while
OSPF has a default route it wins, and without one the site goes straight out of the
fiber. The cellular uplink puts no default route in main by default (see the
interface below), so the site never goes out through it unencrypted unless asked
to.

### Metered data

Cellular data costs money, and the backup tunnel is up all the time. With BFD at
300 ms × 3, each WireGuard packet about 110 bytes, that alone is about 30 MB a day
in each direction, about 1 GB a month. That's why BFD runs on the fiber tunnel
alone. The cellular tunnel only needs OSPF hellos (every 10 s, about 1 MB a day)
and WireGuard's keepalive (25 s, through the carrier's NAT). It's already up when
it's needed, and only its own failure is detected at OSPF's pace. The guide should
show the numbers.

## Pinning a tunnel to its uplink

The hub has one address. Both tunnels' encrypted packets go to it, and the main
table decides how they go out. But the main table's default route is the one OSPF
learned *through a tunnel*, so on its own:

- `wg-lte`'s packets would leave through the fiber (or, worse, through `wg-fiber`
  itself), so the backup would test the wrong path and fail along with the fiber;
- once the tunnels carry the default route, a tunnel's own packets would be routed
  into a tunnel.

So a WireGuard interface gets an **underlay**: the uplink interface, by name, that
its encrypted packets must use.

- **Document:** `fwconfig.WireGuard.Underlay` (interface name). Validation: the
  interface exists in the instance, isn't the WireGuard interface itself or another
  tunnel, and can supply a gateway (DHCP, a modem, or a static gateway, D4); it is
  in the main table (no VRF, as for policy routes, D5).
- **Render:** the interface's WireGuard config gets `FwMark =
  fwconfig.UnderlayMark(i)`, a mark in a range of its own (see "Marks" below).
  Rendering stays pure: the mark comes from the document alone.
- **Agent** (`internal/agent/underlay.go`): one `ip rule fwmark <mark> lookup
  <table>` per underlay (proto 99, table and pref `fwconfig.UnderlayTable(i)`), and
  in that table the uplink's default route: the DHCP lease's router, the modem
  bearer's gateway (or `dev wwan0` for a point-to-point bearer), or the static
  gateway. It is planned like the policy routes (`planPolicyRoutes`): a pure
  function over the parsed `ip -j rule`/`route` and the uplinks' gateways, run on
  apply and again when a lease or bearer changes (`onDHCPChange`, and the modem's
  equivalent). `ignore_routes_with_linkdown` is set on the underlay, as for policy
  route devices, so a dead uplink's route isn't used.
- **The hub's address must not be learned through the tunnels.** It is reached only
  by the underlay tables, so if OSPF tells the site how to reach it, nothing breaks.
  But the hub should still not announce its own tunnel endpoint into OSPF. The guide
  says so, and on a Portitor hub it's a route map.

**Marks.** The skb mark is shared: policy routes set
`fwconfig.PolicyRouteMark(i)` in `prerouting_policy`, NAT64 marks its packets, and
the shapers test `meta mark 0` in forward. A WireGuard socket's mark is set only on
packets the firewall sends itself, which none of these chains see, but its value
still must not be one of theirs. `UnderlayMark` gets its own range, beside
`PolicyRouteMark`, with a test that the ranges don't overlap.

**Reverse path filtering.** A strict RPF check on the underlay
(`Interface.RPF`, `fib saddr . iif`) would drop the hub's replies: the main table
says the hub is reached through a tunnel, not through the uplink. Either
validation refuses RPF on an underlay, or the RPF chain matches with the mark
(`fib saddr . mark . iif`) *(verify that this resolves through the fwmark rule)*.
Phase 1 refuses it.

**Firewall rules.** The WireGuard auto rules already accept the tunnel's port.
What's new is the outgoing side: with an underlay, the output chain gets an auto
accept for UDP to the peer's endpoint port out of the underlay, so a user's output
rule can't cut the backup off by accident. It's rendered from the document, like
the syslog servers' (`syslogOutputRules`).

The same pinning is useful without a modem (fiber plus DSL, two ISPs), so it is
phase 1 and is tested with two veth uplinks in `dev/lab`. IPsec tunnels could get it
later through charon's socket mark (`charon.plugins.socket-default.fwmark`)
*(verify)*. They aren't in phase 1.

## The modem: interface kind `wwan`

### How it runs

ModemManager owns the modem: it finds it, unlocks the SIM, registers, and sets up
the data bearer over QMI or MBIM. It doesn't configure addresses or routes. On a
desktop NetworkManager does that, and here **the agent** does:

1. On apply the agent finds the modem the interface names (D2), and through
   ModemManager sends the PIN, sets the allowed modes and roaming, and connects a
   bearer with the APN (`Simple.Connect`).
2. It reads the bearer's IP config (method `static` on QMI/MBIM raw-ip: address,
   prefix, gateway, DNS) and puts it on the net device the bearer names, like the
   DHCP client does with a lease. A bearer with method `dhcp` gets the agent's DHCP
   client.
3. It watches the modem's state (ModemManager's D-Bus signals, through godbus, D3)
   and reconnects with backoff when the bearer drops, the way `linkwatch.go` wakes
   the DHCP clients.

Everything that changes the system goes through `agent.Runner` (`ip`, and `mmcli`
if D3 picks it). Planning is a pure function over the modem's state and the
document (`planWWAN`), tested with recorded ModemManager answers.

For a virtual firewall, the net device (`wwan0`) moves into the instance's
namespace like any interface. The control device (`cdc-wdm0`) and ModemManager stay
in the root namespace with the agent *(verify that a QMI bearer survives the
move)*.

### Configuration

`interface <name> { kind wwan; wwan { ... } }`, leaves on the interface's row
(`wwan_*` columns):

| Leaf | Meaning |
|---|---|
| `modem` | which modem (D2): its equipment id (IMEI), or `any` when there is one |
| `apn`, `username`, `password` | the bearer; `password` is `px:secret` |
| `pin` | the SIM PIN, `px:secret` |
| `ip-type` | `ipv4`, `ipv6`, `ipv4v6` (default) |
| `allowed-modes` | `any` (default), `4g`, `4g-5g`, `5g`, with a preferred one |
| `roaming` | allowed or not (default not) |
| `default-route` | a default route in the main table, metric `route-metric` (default off: the uplink is then only an underlay) |
| `route-metric` | default 200, above the DHCP client's 100 |

A mobile site that has only the modem sets `default-route`, the same as a WAN on
DHCP. In the document: `fwconfig.WWAN` on the interface, validated as usual (the
APN by regex, no control characters in anything that reaches ModemManager). The
PIN and password are tagged `secret:"true"`.

### State, events, GUI

- **State** (`portitor-state.yang`, a `wwan` list per instance; agent
  `GET /v1/wwan`): model, firmware, IMEI, operator, registration, access
  technology, signal (RSSI, RSRP, RSRQ, SINR), bearer up/down, addresses, bytes.
  New state leaves get SNMP numbers (`-update`).
- **Events** (appended to `events.Kinds` and `event-kind`): `wwan.down` (alarm,
  clear mode: raised when the bearer is lost, cleared when it's back),
  `wwan.sim` (PIN wrong, SIM missing or locked: ack mode), `wwan.roaming`. Which
  path the traffic takes is OSPF's state. An OSPF neighbour that goes down should
  already be an event, and if it isn't, `ospf.neighbor-down` is added here and is
  the event "fiber lost, on backup" for this setup.
- **GUI:** Network → Interfaces, kind *Mobile (4G/5G)*, the fields above. A status
  panel shows signal and operator. The guide is `docs/cellular-backup.md`: the
  modem, the hub (a Portitor hub step by step, and a generic FRR one), the costs,
  and the data use.

### Packages

`modemmanager`, `libqmi-utils`, `libmbim-utils` go into install.py's
`AGENT_PACKAGES` and `iso/packages.txt`. ModemManager starts only when an interface
of kind `wwan` exists, the way the agent unmasks other units only when it uses
them. Filter policy `strict`, so it doesn't probe serial ports it has no business
with. Its udev rules and the AppArmor profiles may need entries *(verify)*. File
integrity: none of this is rendered, so the files stay dpkg's.

## The hub

- **A Portitor hub:** per site, two WireGuard interfaces (`wg-siteA-fiber`,
  `wg-siteA-lte`: one peer each, since one WireGuard peer has one endpoint), OSPF on
  both with the same costs, BFD on the fiber one, `default-information originate`,
  and a NAT rule masquerading the sites' prefixes out of its WAN. Nothing new is
  needed on the hub.
- **Any other router** with WireGuard and FRR (or another OSPF) works the same way.
  The guide gives an FRR example.
- **Many sites:** two interfaces per site is fine for tens of sites. Past that, one
  WireGuard interface per uplink type with point-to-multipoint OSPF is possible but
  needs per-peer AllowedIPs that WireGuard's routing can't share with a default
  route. That's left for later.
- **Two hubs:** two more tunnels, and OSPF picks the cheaper path. Nothing new.

## Mode B: local breakout (phase 4)

The fiber's own default route is used directly, and OSPF's default from the hub
over `wg-lte` is the backup. The hard part is knowing when the fiber's path to the
internet is gone: the ISP's gateway usually still answers. In FRR terms: make the
fiber default a staticd route whose BFD session runs multi-hop to the hub's address
over the fiber underlay (`ip route 0.0.0.0/0 <gw> bfd multi-hop source <wan>
profile <p>`, *verify the syntax and that it follows the underlay mark*), at a
distance below OSPF's. While BFD is up the static route wins. When it drops, the
route is withdrawn and OSPF's default over `wg-lte` takes over. This builds on the
existing BFD static routes (`Instance.RouteBFD`, rendered by staticd), and adds the
multi-hop peer and the source to them. Site-side NAT then has to be per uplink
(the zone's two interfaces, each masqueraded), and connections are lost on a switch.

## HA (firewall clusters)

A SIM is in one host. A cluster would need a modem in each, the standby's bearer
up behind its closed gate, and the underlay tables on both. That's possible, since
the configuration's interfaces are already per pair, but the identity of the modem
(D2) differs per host. Phase 1-3 refuse a `wwan` interface in a cluster with a
clear message.

## SMS, later

The same modem can send SMS through ModemManager's Messaging interface, which is
what makes it useful for notifications when the internet is down. It fits as a
notification target (`internal/notify`: a container in `target`, a case in
`notify.Send`), sent through the firewall's agent (`POST /v1/sms`, global admins'
targets only), since portitor-config can't reach the modem and the point is to
work without the internet. It's a design of its own, after phase 2.

## Phases

0. **Lab spike.** A real modem passed through to the QEMU VM (`iso/vm.sh`, USB
   passthrough): ModemManager, a raw-ip QMI bearer, the device moved into a
   namespace, the bearer's behaviour when the signal drops. The *(verify)* items.
1. **WireGuard underlay** (useful on its own): document, validation, the mark,
   `underlay.go`, the output auto rule, refusing RPF, the YANG leaf (a leafref to the
   interface, confcheck renaming and refusing deletion), GUI field. Tested in
   `dev/lab` with two veth uplinks and a hub container running FRR, ending in a
   failover test (pull one uplink, check the default route moves within 2 s, then
   comes back).
2. **`wwan` interface kind:** `planWWAN`, ModemManager, packages, YANG, model,
   builder, GUI.
3. **State, events, the guide.**
4. **Mode B.**
5. **SMS target** (its own design).

## Decisions

- **D1. Hub egress first (mode A), local breakout later?** Recommended: yes. It's
  routing alone, with connections that survive a failover.
- **D2. How a `wwan` interface names its modem:** IMEI (stable, survives USB port
  changes, wrong after a modem swap), USB path (stable per port), or "the only one".
  Recommended: IMEI, with `any` allowed when there's one modem.
- **D3. ModemManager over D-Bus (godbus, signals) or `mmcli -J` (through the
  Runner, polled)?** Recommended: D-Bus to read and watch, so there's no polling.
  The actions go through the Runner as `mmcli` so a dry run still works.
- **D4. An underlay on a static uplink:** a new `gateway` leaf on the interface,
  or the static default route through that interface? Recommended: the route.
  Nothing new, and the existing gateway stays in one place.
- **D5. An underlay in a VRF:** refused in phase 1 (as for policy routes). A VRF
  per uplink is the other way to pin tunnels, but WireGuard can't bind its socket to
  a VRF without the fwmark anyway.
- **D6. RPF on an underlay:** refused, or matched with the mark? Recommended:
  refused in phase 1, revisited after the lab.
- **D7. BFD on the cellular tunnel:** off by default, with the data use stated in
  the GUI and the guide when someone turns it on? Recommended: yes.
