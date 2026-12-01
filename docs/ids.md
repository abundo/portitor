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

What the IDS sees is chosen on the firewall rules, as security profiles are on
other firewalls' policies: an **accept** rule of the input or forward chain has an
**Inspect (IDS)** switch. Every connection that rule lets in is inspected, in both
directions, for as long as it lasts. A connection no such rule let in is never
inspected.

So you can inspect exactly what matters: the port forwards to your servers, the
guest network's traffic to the internet, or connections from one country's
addresses, with the rule's interfaces, addresses and services. Rules with Inspect
show an **IDS** badge in the rules list.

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

An alert on what a connection carried can come only once Suricata has the
connection's data together, which may be when the connection ends or about a
minute after its last packet. The panel keeps the latest 2000 alerts of the
firewall. Type in the filter box to
show only the alerts that contain every word typed (`192.168.1.10 trojan`). An
administrator of a virtual firewall sees that virtual firewall's alerts only.

Alerts also go to the firewall's journal, at severity *info*, so
[Syslog](syslog.md) servers whose severity includes *info* receive them too.

## The ruleset

Every virtual firewall's IDS uses the firewall's ruleset. It is set on the host
(the firewall's own virtual firewall), by an administrator of the whole firewall:
**Ruleset URL** is where it is downloaded from, a `.tar.gz` of `.rules` files or a
single `.rules` file. Empty, it is
[Emerging Threats Open](https://rules.emergingthreats.net/), a free ruleset of some
40,000 rules.

The firewall downloads the ruleset when an IDS is first turned on and when the URL
changes. To keep it up to date, add a task under **Services → Scheduled tasks**
of the kind **Download the IDS ruleset**, for example with the schedule `@daily`.
A new version is loaded without stopping the IDS. **Run now** on the task, or this
on the firewall's console, downloads it at once:

    portitor request ids ruleset update

The IDS page shows the ruleset on the firewall: whether the last download worked,
how many rules are enabled, and which tasks download it.

A ruleset that downloads but holds no rules, or is larger than 100 MB, is
refused, and the previous one stays.

## What it costs

Suricata takes CPU in proportion to the traffic it inspects, and some 500 MB of
memory per virtual firewall with the default ruleset; loading the rules takes
some 25 seconds, at each start and commit that changes the IDS. The copies go to
Suricata through the kernel's logging interface, one packet at a time, which
drops copies when Suricata can't keep up: it then misses parts of connections and their alerts, while the traffic
itself is never slowed. The IDS page counts the lost copies (since Suricata
last started); when the count grows, inspect fewer connections. Inspect what matters rather than everything, and watch
the dashboard's CPU and memory as you turn rules on.

## Application matching

The IDS page also holds the *Fail closed* setting of the rules that match by
application, which run a Suricata of their own whether the IDS is on or not. See
[Matching by application](rules.md#matching-by-application).

## Firewall clusters

Both firewalls of a [cluster](cluster.md) run the IDS. The traffic goes through
the active firewall, so that is where the alerts come from: after a takeover,
pick the other firewall in the log panel.
