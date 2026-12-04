<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# File integrity

Each firewall checks its own files, and tells you when one was changed by
anything but Portitor or an update: an admin editing a file by hand on the
firewall, a package installed by hand, or an intruder. It checks:

- **The files Portitor writes**: the rulesets, BIND's, FRR's, the DHCP
  server's, WireGuard's, OpenVPN's and IPsec's configuration, and the like,
  against what Portitor wrote there last.
- **The Debian packages' files**: the programs and libraries, and their
  configuration files, against the checksums their packages carry.
- **Portitor's own files**: its programs and units, against how the last
  update installed them.
- **The installed packages**: a package installed, removed or upgraded outside
  an update.
- **Files no package owns, where they would run something**: `/usr/local`,
  the cron directories and crontabs, systemd's units in `/etc/systemd/system`,
  `/etc/sudoers.d`, `/etc/profile.d`, `/etc/ld.so.preload` and the SSH keys of
  root and the users (`~/.ssh`). A file added or changed there is reported; one
  removed is not.

The check is made so that it doesn't raise false alarms:

- A file is compared with what Portitor itself wrote there last, byte for
  byte, with its permissions. A commit, or an update of Portitor that writes
  the files differently, is never a finding.
- A change is reported **once**, when it is found. It is reported again only
  if the file changes again, and once more when it is put right. A file that
  stays changed shows on the Dashboard, but sends no more messages.
- An update, from the GUI (Admin → Updates) or with install.py on the shell,
  is no finding: the checks wait while it runs, and what it changed is what
  they compare with afterwards. A package or Portitor file changed before the
  update is reported when the update starts, and stays reported after it. The first check after Portitor is installed
  takes the firewall as it is.
- Portitor never puts a changed file back on its own: that would hide what
  happened. You decide (see below).

## Where findings show

- **Dashboard**: a *File integrity* card lists the changed files of every
  firewall, for global admins and viewers. It isn't there while there is
  nothing to tell. The eye button shows how the file differs: the lines
  changed, or, for a file holding a key or password, only that its content is
  different.
- **Alarms**: each finding is an alarm of kind `integrity.changed`, named by
  its file, open until it is both resolved and acknowledged. Every finding,
  change and resolution is also one line in the journal with the syslog
  identifier `portitor-event` and the field `PORTITOR_EVENT=integrity.changed`
  (a warning; a resolution is a notice). Send the journal to your SIEM under
  [Syslog](syslog.md) and alert on that identifier. (Releases before this one
  used the identifier `portitor-integrity`.)
- **The state**: `system integrity` in the CLI (`info from state / system
  integrity`), the API and NETCONF, and in SNMP's PORTITOR-MIB.

## Putting a file back

On the finding's dialog, **Write the files back** applies the firewall's running
configuration again, which writes every file back as Portitor renders it and
reloads the services whose files change. In the CLI it is the firewall's
`reapply` action (`tools system firewall <name> reapply`). The next commit that
changes the file puts it back too. Either way the journal says that the change
was overwritten.

If the change was wanted, make it in Portitor's configuration instead: a file
edited by hand is replaced at the next commit that changes it.

## Accepting a change

A change to a Debian package's file, to Portitor's files, to the installed
packages or to a file no package owns can't be written back by Portitor. If it is intended (a package
installed on purpose, a configuration file of a package edited by hand),
**Accept the change** on the finding's dialog, with a comment saying why. The
finding goes away, the journal records who accepted it, and:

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

The firewall watches the files it checks: a change is checked, and reported,
within a few seconds. What happens while it can't watch (while it starts, or
with the disk mounted on another system) is found by the check when it starts
and by the regular checks above. Where the kernel doesn't allow the watch (in
some containers), only the regular checks run; the state says so
(`watching false`).
