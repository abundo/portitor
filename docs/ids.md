<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Intrusion detection (IDS)

Under **Firewall → IDS**, each virtual firewall can run
[Suricata](https://suricata.io/) as an intrusion detection system. Suricata
inspects a copy of the connections you choose and reports what its ruleset
matches: exploit attempts, malware calling home, scans, and protocols used in ways
they shouldn't be. Its reports are **alerts**.

The IDS only inspects: it never blocks or delays traffic, and a firewall whose IDS
stops or falls behind forwards traffic as before. To act on an alert, add a rule,
an address to an IP list, or a DNS blocklist.

## Choosing what is inspected

What the IDS inspects is chosen per rule: input and forward **accept** rules have an
**Inspect (IDS)** switch. Connections those rules accept are inspected both ways.
Others never are.

Inspect what matters: port forwards to servers, guest traffic, a country's
addresses. Such rules show an **IDS** badge.

## Turning it on

1. Open **Firewall → IDS** with the virtual firewall selected, turn on
   **Enabled**, and **Save**.
2. Optionally, set **Home networks**: the networks the rules protect. Many rules
   look for traffic from outside to your networks or from your networks out, so
   this matters. Left empty, it is the prefixes of the virtual firewall's
   interfaces.
3. Under **Firewall → Rules**, turn on **Inspect (IDS)** for the accept rules
   whose connections you want inspected.
4. Commit.

The IDS page says how many rules have Inspect, and warns when none has: the IDS
then sees nothing. The first time, the firewall downloads the ruleset, which
takes a minute; until then the IDS runs without rules.

## The alerts

Open the log panel (the button at the bottom of the window, or **Alerts** on the
IDS page) and pick the **IDS alerts** tab. Each alert shows:

| Column | |
|---|---|
| Severity | high, medium or low, from the rule's class |
| VF | the virtual firewall where the traffic was seen |
| Protocol | the IP protocol, and the application protocol Suricata recognised (`TCP/http`, `UDP/dns`) |
| Source, Destination | addresses and ports |
| Signature | what the rule says it found |
| Category, SID | the rule's class and number, to look it up |

- An alert on a connection's content may come only when the connection ends, or
  about a minute after its last packet.
- The panel keeps the latest 2000 alerts.
- The filter box shows alerts containing every word typed (`192.168.1.10 trojan`).
- A virtual firewall admin sees only that virtual firewall's alerts.

Alerts also go to the firewall's journal, at severity *info*, so
[Syslog](syslog.md) servers whose severity includes *info* receive them too.

## The ruleset

All virtual firewalls use the firewall's ruleset. A global admin sets it on the host:

- **Ruleset URL**: a `.tar.gz` of `.rules` files, or one `.rules` file.
- Empty: [Emerging Threats Open](https://rules.emergingthreats.net/), free, about
  40,000 rules.

The ruleset is downloaded when the IDS is first turned on and when the URL changes.

- To keep it current, add a scheduled task **Download the IDS ruleset** (e.g.
  `@daily`).
- New versions load without stopping the IDS.
- To download now, use **Run now** on the task, or on the console:

    portitor request ids ruleset update

The IDS page shows the ruleset on the firewall: whether the last download worked,
how many rules are enabled, and which tasks download it.

A ruleset that downloads but holds no rules, or is larger than 100 MB, is
refused, and the previous one stays.

## What it costs

- CPU use grows with the traffic inspected.
- Memory: about 500 MB per virtual firewall with the default ruleset.
- Loading the rules takes about 25 seconds, at each start and each commit that
  changes the IDS.
- When Suricata can't keep up, it misses copies (and alerts). Traffic is never
  slowed. The IDS page counts lost copies.

Inspect what matters, not everything. Watch CPU and memory on the dashboard as you
turn rules on.

## Application matching

The IDS page also holds the *Fail closed* setting of the rules that match by
application, which run a Suricata of their own whether the IDS is on or not. See
[Matching by application](rules.md#matching-by-application).

## Firewall clusters

Both firewalls of a [cluster](cluster.md) run the IDS. The traffic goes through
the active firewall, so that is where the alerts come from: after a takeover,
pick the other firewall in the log panel.
