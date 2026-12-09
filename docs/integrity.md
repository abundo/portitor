<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# File integrity

Each firewall checks its own files and reports changes not made by Portitor or an
update: a hand edit, a package installed by hand, or an intruder. It checks:

- **The files Portitor writes**: the rulesets, BIND's, FRR's, the DHCP
  server's, WireGuard's, OpenVPN's and IPsec's configuration, and the like,
  against what Portitor wrote there last.
- **The Debian packages' files**: the programs and libraries, and their
  configuration files, against the checksums their packages carry.
- **Portitor's own files**: its programs and units, against how the last
  update installed them.
- **The installed packages**: a package installed, removed or upgraded outside
  an update.
- **Unpackaged files in places that run code**: `/usr/local`, cron, units in
  `/etc/systemd/system`, `/etc/sudoers.d`, `/etc/profile.d`, `/etc/ld.so.preload`,
  `~/.ssh`. Added or changed files are reported; removed ones are not.

The check is made so that it doesn't raise false alarms:

- A file is compared with what Portitor itself wrote there last, byte for
  byte, with its permissions. A commit, or an update of Portitor that writes
  the files differently, is never a finding.
- A change is reported **once**, when it is found. It is reported again only
  if the file changes again, and once more when it is put right. A file that
  stays changed shows on the Dashboard, but sends no more messages.
- Updates (GUI or install.py) are not findings. Changes made before an update stay
  reported.
- The first check after install takes the firewall as it is.
- Portitor never puts a changed file back on its own: that would hide what
  happened. You decide (see below).

## Where findings show

- **Dashboard**: a *File integrity* card lists changed files (global admins and
  viewers; hidden when empty). The eye button shows the changed lines, or only that
  a secret file differs.
- **Alarms**: kind `integrity.changed`, per file, open until resolved and
  acknowledged.
- **Journal**: syslog identifier `portitor-event`, field
  `PORTITOR_EVENT=integrity.changed` (warning; resolution: notice). Forward it with
  [Syslog](syslog.md) and alert on it in your SIEM. Older releases used
  `portitor-integrity`.
- **The state**: `system integrity` in the CLI (`info from state / system
  integrity`), the API and NETCONF, and in SNMP's PORTITOR-MIB.

## Putting a file back

**Write the files back** (finding's dialog) reapplies the running configuration and
reloads affected services. CLI: `tools system firewall <name> reapply`. The next
commit touching the file restores it too. The journal records the overwrite.

If the change was wanted, make it in Portitor's configuration instead: a file
edited by hand is replaced at the next commit that changes it.

## Accepting a change

Package files, Portitor's files, installed packages and unpackaged files can't be
written back. If a change is intended, click **Accept the change** with a comment.
The finding goes away, the journal records who accepted it, and:

- a package's file is quiet until it changes again; the accepted ones are
  listed in the state as `system integrity-acknowledged`;
- for Portitor's files, the installed packages and files no package owns,
  what is there now is what later checks compare with.

In the CLI it is the firewall's `acknowledge` action
(`tools system firewall <name> acknowledge path <path> comment "<why>"`).
A changed file Portitor writes can't be accepted: put it back, or make the
change in the configuration.

## Settings

Under **Admin → Settings**, *File integrity*:

- **Check the files**: on by default. Off, nothing is checked or reported.
- **Check written files every (minutes)**: 5 by default, 1 to 1440. A commit
  always checks the files it writes.
- **Check packages every (hours)**: 24 by default, 1 to 168. This check reads
  every file of every package, at low priority; it takes a minute or so. A
  changed file is checked within seconds anyway (see below); this is the check
  of what happened while the firewall wasn't watching.

A firewall cluster's firewalls each check their own files.

## How quickly a change is found

- Changes are reported within seconds.
- Changes made while not watching (at start, disk mounted elsewhere) are found by
  the startup and regular checks.
- Where watching isn't possible (some containers), only regular checks run
  (`watching false`).
