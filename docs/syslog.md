<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Syslog

A firewall keeps all its logs in the systemd journal: its own, its services' (BIND,
DHCP, FRR, OpenVPN, ...) and every virtual firewall's. **Services → Syslog** shows
the journal and forwards it to remote servers (SIEM, Graylog, rsyslog, syslog-ng).

- Syslog belongs to the firewall, not a virtual firewall (CLI: top-level
  `syslog-server`).
- Global admins and viewers see the page. Only global admins change servers and
  follow the journal.
- In a cluster, both firewalls send their own logs.

## Syslog info

- **rsyslog**: its unit (`rsyslog.service`), whether it runs and since when. It runs
  only while there are syslog servers.
- **Syslog servers**: the servers of the deployed configuration.
- **Journal**: its size on disk, and whether it is kept over reboots
  (`/var/log/journal`) or in memory only (`/run/log/journal`); the oldest entry.
- **Journal**: the journal as it comes (`journalctl --follow`), starting with its
  last 500 entries, with a filter over the lines.

## Syslog configuration

Each server has:

- **Address**: an IPv4 or IPv6 address (no host names).
- **Protocol** and **Port**: UDP or TCP, port 514 by default.
- **Format**: RFC 3164 (BSD syslog, rsyslog's traditional forward format) or
  RFC 5424. RFC 5424 over TCP is framed by octet counting (RFC 6587).
- **Severity**: the entries of this severity and the more urgent ones are sent;
  `info` leaves out only debug messages.

A disabled server is left out. Commit to apply a change.

- Each server has its own queue. A server that is down blocks nothing else.
- TCP: up to 10,000 messages wait and are sent when the server is back.
- UDP: messages sent while a server is down are lost.
- On its first start, only new log entries are sent, not older ones.

The firewall's output chain accepts the messages to the servers by itself (the auto
rule "syslog"), whatever its own rules say.

rsyslog's config replaces `/etc/rsyslog.conf` (the original is kept as
`rsyslog.conf.portitor-orig`): it only forwards, and writes no log files of its own
(`/var/log/syslog` and the like); the journal keeps the logs on the firewall.
Messages are sent in clear text: TLS is not offered.
