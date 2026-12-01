<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Design: application matching with Suricata

Status: all decisions (D1-D6) made 2026-11-30 (see "Decisions" at the end).
Phase 1 (IDS) built 2026-11-30 and tested on the lab cluster with Suricata 7.0.10
(NFLOG one packet per message: batching loses packets; alerts verified through the
agent's API); phase 2 built 2026-11-30 and tested on the lab cluster 2026-12-01 with
Suricata 7.0.10 (forward and input rules, the host and a virtual firewall, TCP and
IPv4; fall-through, app-drop, fail-open, fail-closed, takeovers): see "As built
(phase 2)" below, which overrides the sections before it where they differ. Not
measured yet: the connection setup rate and Suricata's memory (see Costs).

## Goal

A filter rule can match traffic by its **application protocol**, whatever the port:
"accept TLS to the web servers" also accepts TLS on port 9000, and "drop SSH" also
drops SSH on port 443. Suricata identifies the protocol from the traffic itself.

As a separate, earlier phase, Suricata also runs as an **IDS**: alerts from a ruleset
(ET Open) are shown in a log view and have no effect on what passes.

What this design doesn't cover: Suricata IPS signatures that drop traffic, TLS
interception, and URL or category filtering.

## The problem: the verdict comes too late

A rule decides on a connection's first packet. The SYN is accepted, conntrack
remembers the connection, the established/related accept (the second rule in every
chain) lets the rest through, and `ct mark` holds the rule's id for the counters.

Suricata can't name the protocol until it sees the payload: TLS after the
ClientHello, SSH after the banner, HTTP after the request line. That is packet 4 or
later, after the handshake has passed. Application matching is therefore a
**deferred verdict**:

1. **Provisional accept.** A rule with an application matches the first packet on
   everything except the application (addresses, interfaces, services: any port when
   it names none) and accepts it as usual: `ct mark` is set to the rule id, the
   counters count the connection, and the rule's log statement logs it. It also
   records that the connection is **pending** for that rule.
2. **Queue.** A pending connection's packets go to Suricata (`queue num <n> bypass`)
   until a verdict.
3. **Identify.** A Suricata rule generated per application sets the packet mark
   (`nfq_set_mark`, Suricata 7). The ruleset turns that mark into the connection's
   application (see "Where the application is kept"). Suricata then bypasses the
   flow, and later packets don't reach the queue.
4. **Decide.** A rule placed before the established/related accept checks every
   identified connection that was accepted provisionally. If its application is one
   the rule allows, the connection is marked **settled** and handled as established
   from then on. If not, it **falls through** to the rules after it (see
   "Fall-through") and, when none matches, meets the policy: dropped, counted as
   dropped by the rule (`render.AppDropCounter`), logged with the rule's prefix and
   action `app-drop`, with a TCP reset for TCP.
5. **Unidentified.** Some connections are never identified: too few packets, an
   unknown protocol, or encryption Suricata can't see into. After a limit
   (`app-timeout`, default 10 packets in each direction or 5 s, whichever comes
   first) Suricata gives the verdict `unknown`. The rule decides what happens then:
   `on-unknown accept | drop`, default drop. A rule that names `unknown` as an
   application accepts these explicitly.

The consequence, which the user docs have to state: **the first few packets of a
connection pass before its application is known**. A drop rule by application drops
the connection, but not before its handshake.

### Fall-through

Without it, a rule with an application **shadows every rule after it**. With rule 1
"accept tls to 10.0.0.5" and rule 2 "accept ssh to 10.0.0.5", an SSH connection to
10.0.0.5 matches rule 1 provisionally (any port), is identified as ssh, and is
dropped: rule 2 never sees it, because the chain ran only on the first packet. That
would be the most surprising behaviour of the feature, so it is not acceptable.

The fix: run the rules after it again **on the connection, not the packet**.
For each rule with an application, the renderer writes a chain
`app_after_<rule id>` with the user's rules that follow it, matched on what conntrack
remembers of the first packet rather than on the current packet:

- addresses as `ct original ip saddr`/`daddr` (in forward after DNAT: the
  destination as `ct reply ip saddr`, which is what the forward rules saw);
- ports as `ct original proto-dst`, the protocol as `ct original protocol`;
- ICMP type and code can't be read from conntrack, so a rule that matches them
  isn't written into such a chain (it can't apply to a TCP or UDP connection with an
  application anyway, and ICMP is never queued);
- interfaces: decided only on a packet in the original direction
  (`ct direction original`), whose `iifname` is the first packet's (the decision
  waits for that packet, as pending connections are queued anyway);
- IP lists and address sets: the same sets, looked up with the `ct original`
  addresses.

The first rule there that matches decides, as in the chain: an accept sets `ct mark`
to its id (so its counters, policers and shapers take over from then on) and
settles the connection, or makes it pending for that rule if it has an application
too (it is queued on); a drop or reject drops it. None matching: the policy. A rule
that can't be written in the `ct original` form (none known yet beyond ICMP) is left
out of the chain, and the validation warns about it.

This also answers drop and reject rules with an application: a drop rule accepts the
first packet provisionally with the verdict reversed. An identified match is dropped,
anything else falls through to the rules after it, as above. Whether to allow them in
the first release is D3.

## Where the application is kept

The connection needs about 8 bits: the application (up to 63 values: unknown, tls,
http, dns, ssh, quic, ...), pending and settled. Options:

- **`ct mark`**: holds the rule id (`render.RuleCounter`). The ids are numbers that
  are never reused, so taking the top 8 bits limits the ids to 2^24. That is a
  change to an invariant ("`ct mark` is the rule's id") but no migration, if no id
  exceeds 2^24 (none can in practice).
- **`ct label`**: bits 1-127 are the VRFs' (`MaxVRFs` 127). Taking 8 of them lowers
  `MaxVRFs` to 119, and a configuration with more VRFs fails validation: a
  production compatibility break, however unlikely.

Decided (D1): the top 8 bits of `ct mark`, the rule id in the low 24. Every place
that reads the mark as the rule id masks it (`ct mark and 0x00ffffff`), and every
place that sets it keeps the top bits (`ct mark set ct mark and 0xff000000 or <id>`):

- `render/nft.go`: the connection counters (`connCountRules`, the reply chain's
  `counter name ct mark map @rule_*`), the accept's `ct mark set`, the rate limits'
  `ct mark <id>` matches, the shapers' `ct mark <id> meta mark 0` test;
- `render/synproxy.go`: its `ct mark set`;
- `internal/agent/connections.go`: the connection's rule from its mark.

`Validate` refuses a rule id at or above 2^24. A test checks that no `ct mark` in a
rendered ruleset is unmasked. Conntrack sync for a firewall cluster carries the mark,
so the verdict survives a failover.

## What keeps working, and what changes

- **Rule counters** keep working. A connection is counted by the rule that accepted
  it provisionally, then, if it falls through, by the rule that takes it over (the
  bytes before that stay with the first). A connection dropped by application counts
  under the rule's `app-drop` counter as well, so the GUI can show "accepted / of
  which dropped by application".
- **Rate limits and shapers** apply by the rule in `ct mark`: the provisional
  rule's first, the deciding rule's after a fall-through.
- **Logging:** the provisional accept logs as now; an app-drop or a fall-through
  logs again with the deciding rule's prefix and the application.
- **The connections view** masks the mark and shows the application.
- **Throughput:** pending connections go through user space (see Costs).
- **Not affected:** rules without an application, NAT, NAT64, policy routes, the
  auto accepts, the input chain's services. An instance without such a rule gets no
  queue and no Suricata.

## Suricata

- **One process per instance** that has a rule with an application (or the IDS on):
  the default instance's `suricata.service`, a VF's `portitor-suricata@<name>`
  through `netns-exec`, sandboxed like the other units. It runs as the user
  `suricata`, with `CAP_NET_ADMIN` for NFQUEUE.
- **Queue numbers:** `render.AppQueue(i)`, one per instance (a namespace has its own
  queues, so the number may be the same everywhere; check this).
- **Rendered files (pure):** `suricata.yaml` (nfq mode `accept`, bypass on, the
  flow timeouts, the app-layer parsers of the applications in use, EVE JSON to a
  socket) and `portitor-app.rules`: one rule per application,
  `pass <proto> any any -> any any (app-layer-protocol:<p>; nfq_set_mark:<m>/<mask>;
  bypass; sid:...;)`, plus the `unknown` rule after `app-timeout`. The IDS ruleset
  (phase 1) is volatile, like an IP list: downloaded by the agent into
  `<state_dir>/suricata/<instance>/rules`, never rendered, and only included.
- **Fail-open:** `bypass` on the queue lets traffic through while Suricata is down,
  and such connections are never settled. A pending connection then stays pending
  and accepted, so a rule with an application behaves like one without. A setting
  `app-fail-closed` (open decision D4) drops pending connections instead.
- **Reload:** a changed rule file is `suricatasc reload-rules`. A changed
  `suricata.yaml` restarts Suricata, and connections pending at that moment fall
  back to fail-open.

## The configuration

- **YANG:** a filter rule's leaf-list `application` (an enumeration in
  `portitor-types.yang`: `unknown`, `tls`, `http`, `http2`, `dns`, `ssh`, `smtp`,
  `imap`, `ftp`, `smb`, `rdp`, `sip`, `quic`, `mqtt`, ...: what Suricata's app-layer
  parsers detect, nothing more) and `on-unknown`. A setting under
  `firewall { application { timeout fail-closed } }`.
- **Why not a service:** a service is ports and protocol numbers
  (`fwconfig.ServiceMatch`), matched on the first packet, and an empty services list
  means any. An application is a deferred verdict. As a service named "ids-https",
  it would make one list mean two things, and a rule with both `https` and
  `ids-https` couldn't be explained. `services` and `application` are combined with
  AND: "tcp/443 and tls" is TLS on 443; "tls" alone is TLS on any port.
- **fwconfig:** `Rule.Applications`, `Rule.OnUnknown`, `Instance.App` (timeout,
  fail-closed, queue), validated against the enumeration. Only forward and input
  rules (an output rule's application would need Suricata on the firewall's own
  traffic; leave it out). Not in NAT or policy routes (a NAT decision is also taken on
  the first packet).
- **Builder:** copies the leaves; nothing to resolve.
- **Render (`render/app.go`):** the provisional match and pending mark in the rule,
  the queue rule, the mark-to-`ct mark` rule, the decide rules before
  established/related (one per rule with an application, matched by the rule id in
  `ct mark`), the drop counters, `suricata.yaml` and the rule file.
- **Agent (`internal/agent/suricata.go`):** starts and stops the unit, reloads it,
  reads EVE JSON (the app verdicts for a connection view, the IDS alerts into a ring
  buffer for `GET /v1/ids/alerts`), downloads the IDS ruleset.
- **GUI:** the rule form gets an "Application" multi-select and "If not identified";
  the rules table shows the applications. The connections view shows each
  connection's application. A log view under Monitor shows the IDS alerts.

## Rule order in a chain (forward and input)

1. IP options drop
2. **app: queue pending connections** (bypass)
3. **app: decide identified pending connections** (settle or drop)
4. established/related accept
5. invalid drop, loopback, ICMP, auto accepts
6. the user's rules (with an application: accept with pending set)
7. port forwards, policy

A SYN-proxied rule (`fwconfig.SynProxy`) with an application works unchanged: the
connection becomes pending after synproxy's handshake.

## Firewall cluster

The active host queues and decides. conntrackd sync carries `ct mark`, so a
settled or dropped verdict survives a takeover. A connection pending during the
takeover is unknown to the new active host's Suricata, which takes it up midstream
(`midstream: true`) and identifies it from the packets it then sees. Tested on the lab
2026-12-01: a settled connection kept going through a takeover with no gap, and one
pending (opened, nothing sent) was identified and settled by the new active host.

## Costs

- A pending connection's packets go to user space: a few per flow, then the flow is
  bypassed. The connection setup rate drops noticeably; measure it in `dev/lab` with
  iperf3 `-P 128` and a connection-rate test before choosing the defaults.
- Suricata's memory: around 100-300 MB per instance with few parsers. On a firewall
  with many VFs that use applications, this adds up.

## Packaging

Suricata comes from Debian (trixie has 7.0.x, which has `nfq_set_mark`; to be checked
in the package's build before phase 2: NFQUEUE support is compiled in). It is added
to `install.py`'s `AGENT_PACKAGES` and to `iso/packages.txt`, so the ISO installs it
without network and an update installs it where it is missing, its distribution unit
masked first (like the other packages) and unmasked by the agent when the default
instance uses it. It is then upgraded with the rest of Debian (point releases and
security updates, the GUI's Debian upgrade). Its rules don't come from the package:
the generated rule file is rendered, and the IDS ruleset is downloaded by the agent
(not `suricata-update`, so the download goes through the agent like the IP lists'
and DNS blocklists'). Add `deploy/apparmor` entries only if Debian ships a profile.

## Phases

1. **IDS only.** Suricata per instance on `af-packet` (no effect on traffic), the
   ET Open ruleset downloaded on a timer, alerts in a log view. Settings:
   on/off, interfaces, ruleset URL. It fits the existing seams (render, agent,
   log ring). Size: small to medium. Built as (decided 2026-11-30): what is
   inspected is chosen by the rules, not by interfaces: an accept rule's
   "Inspect (IDS)" (`ids`, like a FortiGate policy's IPS profile), whose
   connections the ruleset copies to Suricata by NFLOG (`ct mark` is the rule's
   id, so the later packets are found by a set of the inspected rules' ids,
   before the established accept). `ids { enabled home-net }` per virtual
   firewall, the host's `ids ruleset-url`; the ruleset downloaded again by a
   scheduled task of kind `ids-ruleset` on the firewall's task list (not per
   virtual firewall); alerts through the journal (EVE to syslog), as the DNS query
   log. Phase 2's masking of `ct mark` covers the copy line too.
2. **Application matching** as above, on the same process (nfq added to its config).
   Size: medium to large: the `ct mark` split, the chain order, the deferred drop,
   the counters, the GUI, cluster tests (`iso/test-ha.sh`), the lab gate test.
3. **Optional, later:** SNI/ALPN matching ("https" as TLS with ALPN `h2`/`http/1.1`,
   or names as an object), and a connection view by application.

## As built (phase 2)

Where the build differs from the design above:

- **Two processes (D7).** Suricata runs one capture mode, so NFQUEUE (application
  matching) and NFLOG (the IDS) can't share a process: application matching has its
  own unit, `portitor-suricata-app@<name>` (`render.Units.SuricataApp`), every
  instance's, the default one's too, running whenever a rule has applications;
  its `suricata.yaml` and `portitor-app.rules` are rendered into
  `<etc>/suricata-app/<name>/`, and a change restarts it. NFQ in accept mode,
  `exception-policy: ignore`, `stream.inline: no`, `midstream: true`, no outputs.
  Both files are the same whatever the rules name: every application in
  `fwconfig.Applications` has its parser and its marking rule, not only those in use
  (found on the lab: with only `http` marked, a TLS connection to an http-only rule
  got no mark, stayed pending and was accepted for ever), and Suricata 7's parsers
  of other protocols (modbus, dnp3, enip, bittorrent-dht) are off, so their
  connections end `failed`, unknown. A change of the rules' applications doesn't
  restart it; only fail-closed does.
- **The mark** (`render/app.go`): bit 31 pending, bit 30 settled, bits 24-29 the
  application (`fwconfig.Applications`' place + 1; 63 unknown), the rule id in the
  low 24 (`fwconfig.MaxRuleID`, refused above). Every read of the id is
  `ct mark and 0x00ffffff`, in every ruleset (a test checks none is bare).
- **Queueing:** the rule's first packet is queued by the rule itself (`ct mark set
  0x80000000|id queue num 100 [bypass]`), so Suricata sees the SYN; later packets of
  a pending connection by `prerouting_app` and, for input rules' replies,
  `output_app`. `prerouting_app` is at priority dstnat + 1, after NAT: a
  masqueraded reply must reach Suricata with the client's address as its
  destination, as the forward chain saw the original direction, or Suricata takes
  each side for a flow of its own and identifies nothing (found on the lab: at
  mangle + 2 every connection stayed pending). It also comes after the policy
  routes' marks, which Suricata keeps (it sets the AppMask bits alone), and before
  Jool (dstnat + 25). `output_app` is at mangle + 2: an input rule's reply has the
  firewall's address until postrouting undoes a DNAT.
- **Store, then decide on an original-direction packet.** Suricata's mark is on the
  identified packet alone, which next passes the filter chain: there
  `ct mark set meta mark and 0x3f000000 or <pending|id>` keeps it. The decision
  waits for a packet in the original direction, which in the same chain carries the
  first packet's interfaces, addresses (after DNAT) and ports. So the fall-through
  chain `app_after_<id>` is **the following rules rendered as they are**, not a
  `ct original` rewrite; an accept there takes the connection over
  (`ct mark set ct mark and 0x3f000000 or 0x40000000|<its id>`), a following rule with
  applications matches when the stored application is one it allows, and the end is the rule's app-drop
  (counter `rule_<id>_appdrop`, log action `app-drop`, TCP reset). Allowed:
  `ct mark set ct mark xor 0xc0000000` (pending off, settled on). The port
  forwards' accept is not in it, so a port forward through a rule with applications
  is held to them (with it, SSH through a port forward passed a `tls` rule in the
  lab).
- **No `app-timeout`.** Unknown is Suricata's `app-layer-protocol:failed` alone, so
  fail-open stays fail-open; a connection that never sends data stays pending and
  accepted. The packet-count limit would need conntrack accounting and would turn
  Suricata being down into a drop under on-unknown drop.
- **Not with a SYN proxy** in the first release (its own `ct mark set`), and the
  services of a rule with applications are TCP or UDP; with none, the rule matches
  `meta l4proto { tcp, udp }`.
- `firewall application fail-closed` is per virtual firewall (`Instance.AppFailClosed`),
  on the IDS page.

## Decisions

- **D1** (2026-11-30) The application is kept in the top 8 bits of `ct mark`.
- **D2** (2026-11-30) It is a rule's `application`, not a kind of service.
- **D3** (2026-11-30) Accept rules only in the first release: `Validate` refuses a
  drop or reject rule with an application. With fall-through, drop rules are
  possible, but they double the cases to test (reversed verdict, unknown,
  fall-through after a drop rule); add them once accept rules are proven.
- **D4** (2026-11-30) Fail-open or fail-closed is a setting
  (`firewall application fail-closed`), fail-open by default.
- **D5** (2026-11-30) `on-unknown` defaults to drop.
- **D6** (2026-11-30) Phase 1 (IDS) ships on its own first.
- **D7** (2026-11-30) Application matching runs a Suricata process of its own
  (NFQUEUE), apart from the IDS's (NFLOG), which stays as built in phase 1.
