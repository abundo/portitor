<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# SNMP

Under **Services → SNMP**, each virtual firewall can run a read-only SNMP agent
([net-snmp](http://www.net-snmp.org/)) for LibreNMS, Zabbix, PRTG, Observium and
others. It answers:

- system group, interfaces and counters (IF-MIB)
- addresses, routes, protocol statistics (IP-MIB, IP-FORWARD-MIB, TCP/UDP-MIB)
- load, memory, disks (HOST-RESOURCES-MIB, UCD-SNMP-MIB)

Each virtual firewall has its own SNMP agent, which shows that virtual firewall's
interfaces, addresses and routes. The system-wide values (load, memory, disks) are
the firewall's.

## Portitor's own state (PORTITOR-MIB)

The default virtual firewall's agent also answers Portitor's state (what `info from
state` shows in the CLI) for every virtual firewall:

- interfaces, routes, WireGuard peers, DHCP leases, neighbours
- rule and rate limit counters
- BGP, OSPF, IS-IS, VRRP, BFD, NTP, NAT64, OpenVPN
- the host and the cluster

Data is at most about 10 seconds old. Other virtual firewalls' agents don't answer it.

Get the MIB with `sudo portitor mib` and load it into your platform.

- A list is a table indexed by its keys and its parents' keys, as strings.
- A list without keys is indexed by row number.
- A list of values is one comma-separated string.
- Numbers never change between versions.

It is under `1.3.6.1.4.1.8072.9999.9999.1` (net-snmp's arc for experiments) until
Portitor has an enterprise number; `snmp: {base_oid: ...}` in
`/etc/portitor/config.yaml` moves it, and `portitor mib` follows.
`snmp: {agentx: "off"}` turns the subagent off.

## Settings

- **Location** and **Contact**: `sysLocation` and `sysContact`. `sysName` is the
  host name.
- **SNMPv2c community**: read-only, limited to allowed clients. Sent in clear text;
  prefer SNMPv3. Empty: SNMPv3 only. Never shown again; leave empty to keep, or
  turn on **Remove**.

Turning SNMP on needs a community or at least one SNMPv3 user.

## SNMPv3 users

Each user is read-only, with:

- **Authentication**: SHA-256, SHA-512 or SHA (SHA-1), and a password of 8 to 64
  characters. MD5 is not offered.
- **Privacy**: AES (128-bit) with its own password, which encrypts the requests and
  answers (authPriv); or none, for authentication only (authNoPriv). DES is not
  offered.

Passwords can't contain spaces, quotes, `#` or `\`. They are write-only, as the
community is. A disabled user is left out.

The firewall keeps its engine id (which SNMPv3 managers know it by) across restarts.

## Answering requests

The firewall answers SNMP only on the interfaces turned on in the table
(**Answer SNMP**): the ruleset accepts UDP port 161 there (the auto rule "snmp"). With
none, it answers no one.

**Allowed clients** limits access (and the community) to your management platforms'
prefixes or hosts. Empty: any client on those interfaces.

Traps and notifications are not sent; platforms poll.
