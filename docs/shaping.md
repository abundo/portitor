<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Traffic shaping

Shaping makes the firewall the narrowest point of a link, so queues build in the
firewall (CAKE), not in the modem.

- The link stays responsive under load: calls and games keep low latency.
- Bandwidth is shared fairly between hosts and connections.

## How to set it up

On *Network → Interfaces*, open the WAN interface and set:

| Field | Meaning |
|---|---|
| Shape upload (Mbit/s) | What the interface sends. 0 is off. |
| Shape download (Mbit/s) | What the interface receives. 0 is off. |

Set each to about 90–95% of a measured speed test. Too high, and the queue stays in
the modem. Leave download a bit more margin: it is less exact than upload.

Deploy, then run a speed test that measures latency under load (a "bufferbloat"
test); the latency should barely rise during the download and upload.

## What happens

- What the interface sends goes through a CAKE queue at the upload rate
  (`tc qdisc ... root cake bandwidth <n>mbit`).
- What it receives is redirected to an IFB device named `ifb-<interface>` (a hash
  for a long name), with a CAKE queue at the download rate. That device is the
  firewall's own: interface names starting with `ifb-` are reserved.
- The firewall owns the queues of its interfaces: turning shaping off removes the CAKE
  queue and the redirect. A disabled interface is not shaped.
- It needs the kernel's `sch_cake` and `ifb` modules, which Debian's kernel has.

## Shaping a rule

To cap a host, network or service rather than the whole link:

1. Add a rate limit (*Firewall → Rate limits*), mode *Shape*, rate in Mbit/s or kbit/s.
2. Select it in an accept rule's *Rate limit* field.

Connections the rule accepts are queued to that rate, each way, shared with other
rules using the same rate limit. Mode *Police* drops the excess instead.

Example: the guest network gets at most 20 mbit/s each way, all guests together,
with *guests* shaping at 20 mbit:

| In | Out | Services | Source | Destination | Action | Rate limit |
|---|---|---|---|---|---|---|
| guest | wan | | | | accept | guests |

How it works:

- The rule marks its connections (as it does for its counters); each packet of
  them gets the shaper's packet mark where it leaves the firewall.
- While any rule uses a shaping rate limit, each interface gets a class per rate
  limit, under the interface's *Shape upload* rate. This replaces CAKE on that
  interface.
- Packets are queued where they leave: uploads on the WAN, downloads on the inside
  interface. For input rules, only the firewall's answers are shaped.
- Packets already marked by a hairpin port forward keep their mark and are not
  shaped.

## Shaping or rate limits

| | Shaping | Rate limits |
|---|---|---|
| Where | An interface, both directions; or a rule's connections (a rate limit with mode *Shape*) | A firewall rule |
| Over the rate | Queued (delayed), fairly | Dropped (Police) or queued (Shape) |
| For | The whole link: bufferbloat, fairness | A host, network or service: a cap, flood protection |

They combine: shape the WAN, and cap the guest network with a rate limit on its
rules; see [Rate limits](rules.md#rate-limits).
