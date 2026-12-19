<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Writing firewall rules

The *Rules* page (under *Firewall*) decides which traffic each virtual firewall lets
through. This guide explains how the rules are evaluated, what each field means, and
how to build a rule set that is easy to read and safe to change.

## The chains

Each virtual firewall has five tabs, in the order a packet passes them:

1. prerouting
2. input (to the firewall) or forward (through it)
3. output (sent by the firewall)
4. postrouting

| Chain | Traffic | Typical use |
|---|---|---|
| **Prerouting** | as it arrives, before routing | port forwards (DNAT) |
| **Input** | to the firewall itself | SSH or the GUI from the LAN, ping |
| **Forward** | through the firewall, from one interface to another | LAN to Internet, access to a DMZ server, port forwards |
| **Output** | from the firewall itself | usually nothing: leave it open, or limit what the firewall may reach |
| **Postrouting** | as it leaves, after routing | masquerade (Internet sharing), source NAT |

Prerouting and postrouting hold NAT rules, which rewrite addresses; input, forward and
output hold the filter rules, which accept or drop.

A packet is checked against one filter chain only. Traffic from your LAN to the Internet is
*forward*; traffic from your LAN to the firewall's own address (its DNS server, say) is
*input*.

## How a chain is evaluated

Rules are evaluated **top to bottom, and the first match decides**. A packet that no
rule accepts is dropped by the chain's policy. Locked rows show the built-in parts.

Before any chain, packets that fail the [reverse path check](#reverse-path-check) are
dropped. Then each chain runs in this order:

1. **IP options** (input and forward, when switched on under Firewall → Options): IPv4 packets
   with IP options are dropped, before anything else. See [IP options](#ip-options).
2. **Established connections** are allowed. Rules decide only the *first* packet of a
   connection. You never need a rule for return traffic.
3. **Invalid packets** (of no known connection) are dropped (a locked row at the top).
4. Loopback and the ICMP that IPv4 and IPv6 need to work are allowed.
5. **Auto rules** (input only, locked): what enabled services need (DHCP, DNS,
   WireGuard, ACME port 80). In the default virtual firewall, SSH and the GUI stay open
   to the anti-lockout addresses. They come before your rules, so closing an interface
   still keeps DHCP and DNS working.
6. **Your rules**, in the order shown.
7. **Port forwards** (forward only, locked): accepted *after* your rules, so a forward
   rule can still drop them (e.g. to allow a port forward from a few addresses only).
8. **The policy** (locked row at the bottom): everything else is dropped and counted.

## Fields of a rule

| Field | Meaning |
|---|---|
| Chain | input, forward or output. |
| Incoming interfaces | Where the packet comes in (not in output). Interfaces, link ends and interface zones. Empty matches any. |
| Outgoing interfaces | Where the packet leaves (not in input). Empty matches any. |
| IP version | any, IPv4 or IPv6. Addresses already decide it; set it only when the addresses are *any* or IP lists. |
| Services | What the traffic must match: `ssh`, `https`, `ping`, your own from the *Services* page. One of them must match; empty matches any protocol. |
| Source addresses | Addresses, CIDRs, names of hosts and address lists from *Hosts & prefixes*, names of the virtual firewall's IPAM ranges, IP lists as `@name`, or VPN users and roles as `user:name` and `role:name`. Empty matches any. |
| Destination addresses | The same, for the destination. |
| Applications | Input and forward accept rules: the application protocol (TLS, SSH, DNS, ...) whatever the port, identified from the traffic. See [Matching by application](#matching-by-application). |
| If not identified | With applications: what a connection gets whose application could not be identified, drop (the default) or accept. |
| Action | **accept** lets it through; **drop** discards it silently; **reject** discards it and tells the sender (TCP reset, or ICMP port unreachable), so a client fails at once instead of waiting for a timeout. |
| Rate limit | A rate from the *Rate limits* page, which limits or shapes the rule's traffic. See [Rate limits](#rate-limits). |
| SYN proxy | Forward accept rules: answer the TCP handshakes with SYN cookies before the server sees them, against SYN floods. See [SYN flood protection](#syn-flood-protection). |
| Count traffic | On by default: the rule's traffic shows in the *Traffic* column. Off, the rule has no counters and the column stays empty for it (a rate limit on it then shows no traffic either). |
| Log matches | Every packet the rule matches shows in the log panel's *Logged packets* tab. |
| Enabled | A disabled rule stays in the list but is not deployed. New rules start disabled. |
| Description | Shown in the table, in the log and in the ruleset's comments. |

All fields of a rule must match for the rule to match. Within one field, any entry
may match: `Incoming interfaces: lan, guest` matches traffic from either.

**Empty means any.** An empty interface, service or address field does not limit the
rule.

- Renaming an interface or zone updates the rules.
- Deleting one a rule uses is refused.
- A rule naming only disabled interfaces is skipped, never widened to *any*.

### IPv4 and IPv6

A rule may mix IPv4 and IPv6 addresses; it applies to each version its addresses
name. A rule without addresses applies to both, unless *IP version* says otherwise.
A host in *Hosts & prefixes* with both an IPv4 and an IPv6 address covers both.

## Building blocks

- **Interface zones** (*Firewall → Interface zones*) group interfaces: write
  `lan` once instead of `eth1, eth1.20, wg0`, and a new interface joins every rule
  of its zone.
- **Hosts & prefixes** give addresses names: `nas` instead of `192.168.1.10`. Change
  the address once and every rule follows on the next deploy.
- **Address lists** (*Hosts & prefixes*) name a group of addresses, prefixes, hosts
  and other lists, IPv4 and IPv6 together. In a rule, a long list is still one fast
  lookup. Elsewhere (NAT, routes, DNS) it stands for its addresses.
- **Ranges** (*Hosts & prefixes*, inside a prefix of the virtual firewall) name a
  span of addresses, such as `iot`, 192.168.1.20 to 192.168.1.39. A rule of the same
  virtual firewall can match it by name, and it follows when the range changes.
- **Services** (*Firewall → Services*) name protocols and ports. Predefined ones cover
  the common cases (`ssh`, `dns`, `https`, `ping`, `gre`); add your own for an
  application's ports. You can create one from the Service column's search too.
- **Rate limits** (*Firewall → Rate limits*) cap how often a rule matches; see
  [Rate limits](#rate-limits).
- **IP lists** (`@name`) are downloaded address lists, such as a public blocklist or
  CrowdSec decisions; see [Blocklists](blocklists.md) and
  [Blocking with CrowdSec](crowdsec.md).
- **VPN users and roles** (`user:alice`, `role:sales`) match the addresses of
  someone logged in to OpenVPN or IPsec remote access; see
  [Matching VPN users](#matching-vpn-users).

## Matching VPN users

A rule's source or destination can name a VPN user as `user:<name>`, or a role as
`role:<name>`. The rule then matches the tunnel addresses the user, or every member
of the role, has while they are logged in to an OpenVPN server or IPsec remote
access, on this firewall. This lets you write rules for a person or a team rather
than for an address pool:

| Source | Destination | Services | Action | Description |
|---|---|---|---|---|
| `role:sales` | `crm` | `https` | accept | Sales reach the CRM |
| `user:alice` | `192.168.10.0/24` | | accept | Alice reaches the server network |

- When a user logs in, their address joins the rule at once; when they log out, it
  leaves it, and the connections from and to that address are closed, so nothing
  the rule let in stays open. The same happens when a user leaves a role the rule
  names.
- A user's several sessions (a laptop and a phone) all match.
- A role matches its members, and the directory users in a group mapped to it
  (*Admin → Directory*), by their groups when they logged in.
- The user need not exist yet: a directory user is added to the users at their first
  login. A role a rule names can't be deleted, and renaming a user or role renames
  it in the rules.
- Only filter rules match VPN users, not NAT. The rule applies to IPv4 and IPv6.
- WireGuard peers have fixed addresses: match them by their allowed IPs, or name
  those in *Hosts & prefixes*.

## Rate limits

A rate limit (*Firewall → Rate limits*) is selected in a rule's *Rate limit* field.
Its *Mode* decides what happens to traffic over the rate:

- **Police** drops it.
- **Shape** queues it, so the connections slow down without losing packets; see
  [Traffic shaping](shaping.md#shaping-a-rule). Mbit/s or kbit/s.

Police counts **Mbit/s** or **packets per second**, with a burst (allowed at once
above the rate; 0 is the default). It applies to either:

- **Whole connections** (default): all traffic, both ways, of accepted connections.
  Accept rules only. Use it to cap a host, network or service ("each guest at most
  20 Mbit/s").
- **Matched packets** (*Whole connections* off): on an accept rule, these are the
  **new connections**. Use it against SSH password guessing and floods.

Other settings:

- **Per source address**: each source gets its own rate. For whole connections,
  that is the address that opened the connection. Off: all traffic shares one rate.
- Rules that name the same rate limit share it.
- Renaming a rate limit updates the rules; deleting one a rule uses is refused.

The page shows each rate limit's traffic since the last commit, refreshed every 5
seconds:

- **Traffic**: summed over the rules using it. *In*: from the side that opened the
  connection. *Out*: replies. With the rate over the last 5 seconds.
- **Dropped**: packets dropped for being over the rate. Hover for bytes and, for a
  shaper, per-interface figures.
- A shaper's form shows its queue per interface: sent, dropped, delayed, queued now.
  The rate applies per interface.

Policing makes TCP slow down by losing packets. To queue instead, use *Shape*, or
shape the whole interface; see [Traffic shaping](shaping.md).

Example: at most 1 new SSH connection a second from each address on the WAN (input),
with *ssh* policing 1 packet/s, burst 3, per source address, *Whole connections*
off:

| In | Out | Services | Source | Destination | Action | Rate limit |
|---|---|---|---|---|---|---|
| wan | | ssh | | | accept | ssh |

Example: each guest at most 20 Mbit/s (forward), with *guest host* policing
20 Mbit/s, whole connections, per source address:

| In | Out | Services | Source | Destination | Action | Rate limit |
|---|---|---|---|---|---|---|
| guest | wan | | | | accept | guest host |

### The services' rate limits

The DNS, DHCP and NTP servers answer anyone on their subnets. A flood or L2 loop
could keep them busy. Each has its own rate limit that polices **every incoming
packet**.

- Defaults: *dns server*, *dhcp server*, *ntp server*, 1 Mbit/s each.
- Switch on with *Rate limit* on the DNS, DHCP and NTP pages.
- Tune on the Rate limits page: rate, burst, or *Per source address*.
- *Dropped* on the Rate limits page counts drops.
- It always polices, never shapes.
- It can be deleted only while switched off.

## Matching by application

A rule can match a connection by its **application protocol** rather than its port.

- *Applications: tls* accepts TLS on 443 and 9000 alike.
- *Applications: ssh* accepts SSH, but not something else on port 22.

A separate Suricata identifies the protocol from the first packets. The IDS need not
be on.

How it works, and what follows from it:

- **The first few packets pass** before the application is known (TLS after the
  client hello, SSH after the banner). A refused connection is then cut with a TCP
  reset.
- **Another application falls through** to the next rules, as if the rule had not
  matched. If no later rule accepts it, it is dropped, counted as *app* and logged
  as *app-drop*. This applies to port forwards too.
- **Not identified** (unknown protocol): *If not identified* decides, drop (default)
  or accept. A connection that never sends data stays accepted.
- Combine with services to narrow it: *https* + *tls* is TLS on 443 only.
- It matches TCP and UDP. Other protocols go to the next rules.
- Accept rules in input and forward only, and not with a SYN proxy.
- Traffic auto-accepted for the firewall's services (DNS, DHCP, NTP) never reaches
  these rules.
- **When Suricata is not running**, connections are accepted unidentified, or dropped
  with *Fail closed* (Firewall → IDS, Application matching).
- Identification costs CPU and lowers the new-connection rate. Use it where it
  matters, not on every rule.
- The Connections page shows each connection's application.
- In a [firewall cluster](cluster.md) decisions survive a takeover. Connections still
  being identified are accepted unidentified or identified mid-stream.

## SYN flood protection

A SYN flood sends many TCP SYNs, often from forged addresses, that never complete
the handshake. Each fills the server's queue and the firewall's connection table.

- **The firewall itself** always uses SYN cookies for its own services.
- **Servers behind the firewall** are protected by a rule's **SYN proxy**:
  1. The firewall answers each SYN with a SYN cookie.
  2. Only when the client completes the handshake, the firewall connects to the server.
  3. Forged sources never answer, so the server never sees them.

Switch on *SYN proxy* in a forward rule that accepts:

| In | Out | Services | Source | Destination | Action | |
|---|---|---|---|---|---|---|
| wan | | https | | web server | accept | SYN proxy |

- It applies to the rule's **TCP** services; others (UDP 443 for HTTP/3) are accepted
  as usual. At least one TCP service is needed.
- No **outgoing interfaces**: the SYN is answered before routing. Narrow by incoming
  interface and destination instead.
- **Not for port forwards.** Use it for servers with their own addresses (routed, DMZ).
- **MSS** and **window scale** must match the server:
  - MSS: default 1460 (IPv6: 20 less). Lower it for small MTUs (1452 over PPPoE).
  - Window scale: default 7 (Linux and most others), 8 for Windows. Too low is slow;
    too high loses packets.
- Counting, logging and rate limits work as usual. A rate limit must be for whole
  connections, or a shaper.
- With a SYN proxy, connections not seen from the start (e.g. after a reboot) must
  reconnect. In a cluster, copied connections survive a switchover; handshakes in
  progress are retried by the client.

## IP options

IPv4 options (Record Route, Timestamp, Router Alert, ...) are rare in normal traffic
and have been used to exploit kernel flaws. Source-routed packets (LSRR, SSRR) are
always dropped. Others pass unless you switch on, under **Admin → Settings → IP
options**:

- **Drop packets with options to the firewall**: in the input chain. IGMP's membership
  reports carry the Router Alert option, so IGMP still comes in.
- **Drop packets with options when forwarding**: in the forward chain, to and from the
  hosts behind the firewall.

- Both apply to every virtual firewall, from the next commit.
- The drop comes first, before established connections, so no rule can let them
  through.
- The locked row *IP options* counts the drops.

## Reverse path check

Switch on **Reverse path check** on an interface (Network → Interfaces) to drop
spoofed packets: those from a source that would not be routed back out of that
interface. This is strict uRPF (PF's `urpf-failed`).

- It runs before everything else; no rule can override it. The locked row *reverse
  path* counts the drops.
- The route back is looked up in the interface's VRF. A source with no route fails
  too: add static routes for networks behind other routers.
- Packets to a VRRP virtual router (Routing → VRRP) arrive on its device and must route
  back by its interface. The check is not available on an interface with VRRP in a VRF.
- DHCP clients asking for an address (from `0.0.0.0`), IPv6 duplicate address detection
  (from `::`), router advertisements and neighbour solicitations always pass.
- **Leave it off where routing is asymmetric on purpose**:
  - a second uplink that is not the default route
  - policy routes for incoming traffic
  - a network reached by one path and reaching you by another

## MSS clamping

TCP hosts agree on a maximum segment size (MSS) from their own links, usually 1460
bytes. A smaller link on the way (WireGuard, 6in4, OpenVPN, PPPoE at 1492) should be
found by path MTU discovery. If ICMP is filtered somewhere, connections hang once a
full packet is sent (pages that never load, stalled SSH).

Fix: switch on **Clamp TCP MSS** on the small-MTU interface (Network → Interfaces).
The firewall lowers the MSS in forwarded handshakes, so packets always fit.

- **MSS 0** (default): from the outgoing route's MTU. Incoming handshakes use the
  interface's MTU when known (set, or WireGuard 1420, 6in4 1480).
- **Fixed MSS** (IPv4; IPv6 gets 20 less), both ways: 1452 for PPPoE, 1380 for
  WireGuard over IPv4.
- The MSS is only ever lowered. The firewall's own connections don't need it.

## Fragmented packets

Fragments are **reassembled before any rule sees them**. Every rule sees whole
packets, so ports match fragmented traffic too. No rule for fragments is needed.

- **Forwarded packets are fragmented again** on the way out, as they came in.
  Too-big packets with *don't fragment* (and all IPv6) get an ICMP error to the
  sender. That ICMP is always allowed.
- **Incomplete or overlapping fragments are dropped silently** (after 30 s for IPv4,
  60 s for IPv6). No rule, counter or log sees them.
- Each virtual firewall has its own reassembly memory.
- Packet capture and traffic shaping see the fragments as on the wire.

## Working on the Rules page

- **Edit in place:** cells can be edited directly in the table; a change saves at once
  (it reaches the firewall on the next deploy).
- **Reorder:** drag a row by its grip. Order matters: first match wins.
- **Right-click a row** to insert a rule, a comment or a group above or below it,
  to duplicate a rule just below it (the copy starts disabled) or to delete it.
- **Copy, cut and paste:** right-click a rule and pick *Copy rule* or *Cut rule*, scroll
  to where it should go, right-click a row there and paste it above or below. A pasted
  copy is a new rule that starts disabled; a pasted cut moves the rule itself (the cut
  row is outlined until then), keeping its state and counters. This is the easy way to
  move a rule far in a long list. Paste works within the same chain.
- **Comments** are rows of text between rules; they also end up in the ruleset.
- **Groups** head the rows below them, up to the next group. A group's chevron folds
  them away in the view only: folded rules still apply. Deleting a group keeps its rules.
- **Counters** show the traffic of each rule since the last deploy, counted per whole
  connection, and the locked rows show what each chain drops by default. They update
  every few seconds while the page is open.
- **Locked rows** open read-only. Their *Log* box still works, so you can log the
  invalid packets, an auto rule or what the policy drops.

## Exporting and importing nftables

**Export nftables** downloads the ruleset as `<name>.nft`: live, or with your
uncommitted changes. It is the complete file, locked rows included. Rules using IP
lists `include` files that exist only on the firewall.

**Import nftables** (for administrators) reads an nftables file, such as
`/etc/nftables.conf` from another firewall, into this virtual firewall:

1. Choose the file or paste it, then click *Preview*. Variables (`define`) work, and
   syntax errors show with their line. `include` is refused: paste the included
   files instead.
2. Map the file's interface names to this virtual firewall's interfaces or zones.
   Rules on an interface you leave unmapped are left out.
3. Check what would be created and the list of what is left out, each with the
   reason. *Replace* deletes this virtual firewall's rules and NAT rules first;
   otherwise the imported rules come after the existing ones.
4. Click *Import*. The rules are an uncommitted change: review them, then commit,
   or revert to discard them.

What is imported:

- Rules of filter chains on the input, forward and output hooks, in order. A chain's
  `policy accept` becomes a final accept rule, since Portitor's chains drop what no rule
  accepts.
- Matches on interfaces (`iifname`, `oifname`), addresses, destination ports, protocols,
  ICMP types and the IP version; `accept`, `drop`, `reject` and `log`. A rule's
  comment becomes its description.
- Chains reached by `jump` or `goto` are inlined, in a group named after the chain.
  Their rules get the jumping rule's matches too. A rule that would match the same
  field twice is left out.
- `dnat` in prerouting and `snat` and `masquerade` in postrouting nat chains, as
  port forwards and source NAT.
- A named set of addresses becomes a host/prefix of the same name. If a different one
  of that name exists, the new one is named `<name>-imported`. Ports and ICMP types
  become predefined services where one fits exactly (`ssh`, `dns`), and new services
  otherwise (`tcp-8080`).

What is left out:

- established/related, invalid and loopback rules (Portitor adds these itself)
- chains nothing jumps to
- a `return` with matches, and the rest of its chain
- negated matches (`!=`), source ports, interface wildcards
- `limit` (use a [rate limit](#rate-limits))
- dynamic sets, maps and other statements

## Examples

Internet access from the LAN (forward):

| In | Out | Services | Source | Destination | Action |
|---|---|---|---|---|---|
| lan | wan | | | | accept |

A web server in the DMZ, reachable from everywhere (forward; add a port forward on the
*Prerouting* tab if it has a private address):

| In | Out | Services | Source | Destination | Action |
|---|---|---|---|---|---|
| | dmz | http, https | | webserver | accept |

SSH to the firewall only from an admin network (input):

| In | Out | Services | Source | Destination | Action |
|---|---|---|---|---|---|
| lan | | ssh | admins | | accept |

Block known attackers before anything else (forward, at the top):

| In | Out | Services | Source | Destination | Action |
|---|---|---|---|---|---|
| wan | | | @crowdsec | | drop |

The guest network may reach the Internet but not the LAN (forward; reject so devices
fail fast):

| In | Out | Services | Source | Destination | Action |
|---|---|---|---|---|---|
| guest | lan | | | | reject |
| guest | wan | | | | accept |

## Port forwards

A port forward makes a server on an inside network reachable from outside. A
connection to a port on the firewall's WAN address is sent on to the server's address
and port. Port forwards are set on the *Prerouting* tab.

### How to set it up

Take a web server `192.168.1.10` on the LAN that should answer HTTPS on the WAN
address:

1. On the *Prerouting* tab, add a port forward.
2. **Incoming interfaces:** `wan`, where the connections come in.
3. **Protocol:** `tcp`, with **Destination ports** `443`.
4. **Target address:** `192.168.1.10`. Set a **Target port** only when the server
   listens on another port, for example outside port `8443` to port `443` inside.
5. Leave **Source addresses** empty to allow everyone, or limit them to the
   addresses that may connect.
6. Enable the entry, save and deploy.

**No filter rule is needed.** The forward chain accepts port-forwarded connections in
its locked *port forwards* row, after your rules. A forward rule above that row can
still stop them, for example the *Block known attackers* rule in the examples above.

### Destination addresses

**Destination addresses** match the address the client connected to, before the
translation. With *Incoming interfaces* set, you usually leave them empty. Set them
when:

- **The WAN has several public addresses**, and each address should go to a different
  server, or only one address should be forwarded.
- **The forward has no incoming interfaces.** It then matches on every interface: a
  LAN client connecting to *any* host on that port would be sent to your server.
  Setting the firewall's public address prevents that.

Leave them empty when the WAN address comes from DHCP and can change: a fixed address
would stop matching after the change.

## NAT counters

Each NAT rule (port forwards, source NAT and masquerade) has a **Counter**, on by
default. The **Connections** column shows how many connections the rule has
translated since the last commit, with the size of their first packets. NAT only
handles the first packet of a connection, so this counts connections, not traffic. To
see a port forward's traffic, look at the counter of the filter rule that accepts it.
Turn **Counter** off for a rule you don't need to count.

## Port forwards from inside: hairpin NAT

A port forward normally works only from outside. A LAN client using the public name
(`nas.example.com`, resolving to the WAN address) reaches the firewall instead, and
fails. *Hairpin* makes the port forward work from inside too.

### How to set it up

1. On the *Prerouting* tab, open the port forward. It must have *Incoming
   interfaces* set, usually `wan`.
2. Turn on **Hairpin** and save.
3. Deploy.

No filter rule is needed: the locked *port forwards* row accepts hairpinned
connections. A forward rule above it can still stop them. In the guest example,
`guest → lan reject` also blocks the NAS's public address; add an accept above it if
needed.

### What happens

Take a port forward `wan, tcp 443 → 192.168.1.10:443` with Hairpin on, and a LAN client
`192.168.1.50` that connects to the WAN address `203.0.113.7` on port 443:

1. It comes in on `lan`, so the ordinary port forward doesn't match. The hairpin copy
   does: same protocol and ports, on **every other interface**, to the **firewall's
   own addresses**. The destination becomes `192.168.1.10:443`.
2. The firewall **masquerades** it: the NAS sees the firewall's LAN address as source.
3. The NAS replies through the firewall, which undoes both rewrites. The client sees
   an answer from `203.0.113.7`.

Without the masquerade, the NAS would answer the client directly, and the client
would drop the reply.

Connections from outside are not affected: they still match the ordinary port forward
and keep their real source address.

### Things to know

- **The server sees the firewall as the client** for hairpinned connections. Its logs
  show the firewall's address, and an allow list on the server must include it.
- The hairpin matches **any address of the firewall**, unless the port forward has
  *Destination addresses*. Set them (the public address) if the firewall has several
  addresses and the forward should apply to one only.
- Hairpin needs *Incoming interfaces* on the port forward; without them the forward
  already matches every interface, and the firewall can't tell inside from outside.
- Alternative: split DNS (the public name resolves to the inside address on the LAN).
  It keeps the client's address. Hairpin is simpler when the public address changes
  or you don't run the LAN's DNS.

## Good practice

- **Specific before general.** Put narrow rules (a single host, a blocklist drop) above
  broad ones; a broad accept above them would decide first.
- **Accept what you need; let the policy drop the rest.** You rarely need a final drop
  rule; the policy row already drops and counts it.
- **Use names**, zones and services instead of raw addresses and ports; the table stays
  readable and changes happen in one place.
- **Describe** every rule that isn't obvious; the description shows in the log too.
- **Log while debugging.** Tick *Log* on a rule, or on the policy row, to see what it
  matches or drops; untick it when done.
- **Check the counters.** A rule whose counter stays at zero is never reached: it may be
  shadowed by a rule above it.
- **New rules start disabled**, so you can prepare a change and enable it when ready.

## Deploying safely

- Changes take effect only when you commit (see
  [Committing changes](gui.md#committing-changes)).
- With *auto-rollback*, the last confirmed configuration returns unless you click
  *Confirm* in time. A rule that locks you out undoes itself.
- The *Deploy* page previews the generated ruleset.
