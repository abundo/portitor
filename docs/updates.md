<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Updates

*Admin → Updates* keeps the firewall up to date. Nothing happens until you click a
button.

- **Check for updates** looks for operating system updates and new Portitor
  releases. Security updates are marked.
- **Upgrade N packages** installs the operating system updates. It never removes
  packages, and keeps configuration files you have changed.
- **Install**, next to a Portitor release, updates Portitor. The GUI is away for a
  moment; reload the page when the update is done. Traffic keeps flowing while the
  firewall updates. *Go back* installs an older release the same way.
- **Reboot firewall.** After a kernel update, a banner says that a reboot is
  needed. Traffic stops until the firewall is back up.

Read the release notes before you install a release: the *Dashboard* shows them.

## Automatic updates

Portitor can upgrade the operating system, install Portitor's bug fix releases and
reboot by itself. Set it up under *Admin → Updates → Configuration*, then commit:

- **Schedule**: when to run, as a cron schedule in the firewall's local time
  (`0 3 * * 0` is Sundays at 03:00). Leave it empty to run only when you start it.
- **Reboot**: *when an update asks for it* (a new kernel, say), *always* or
  *never*.
- **Portitor releases**: *bug fix releases* installs the newest release with the
  same major and minor number as the installed one (1.4.0 to 1.4.2, never 1.5.0).
  A release marked broken is skipped. Install a new minor or major release by hand.

*Upgrade now* (*Upgrade cluster now* in a firewall cluster) under *Admin → Updates*
starts a run at once, with the same settings. The card there shows the next
scheduled run, each firewall's step and the log of the last run.

A run doesn't start while a commit waits for confirmation. It stops at the first
step that fails, and the log says why; the firewall keeps running what it had.

## From the console

`sudo portitor install` runs Portitor's installer with its own options, for example
`sudo portitor install --install v1.2.0 --this-host` to update this host alone, or
`sudo portitor install --help` for the rest.

## Before you update

- Make a [backup](backup.md).
- Commit or revert pending changes, and confirm any commit that waits.
- Plan a reboot for a quiet time.

## If an update fails

Before Portitor changes anything, it checks that the new release can read the
firewall's configuration. If it can't (for example, *Go back* to a release older
than the one that last converted the configuration), the update is refused and
nothing changes.

Each update keeps a copy of the installed release and its configuration. After
updating, Portitor checks that the services start and answer. If a step or check
fails:

1. the previous release and configuration are put back,
2. they are started again,
3. the update stops, and the message says which release runs.

With portitor-manager, firewalls updated before the failure stay on the new release.
Those after it are not touched.

Operating system packages that the update installed stay installed. They don't
affect the previous release.

## Updating a firewall cluster

Update the **secondary first**, then the primary. Each firewall hands its traffic
over to the other before it restarts, so the cluster keeps forwarding; clients lose a
packet or two.

A reboot works the same way. See
[Rebooting a firewall for maintenance](cluster-runbook.md#rebooting-a-firewall-for-maintenance).

[Automatic updates](#automatic-updates) do this for you. Start them on the primary's
GUI, or on the cluster in portitor-manager. They only start when the cluster can fail
over.

1. The standby is updated first.
2. The active firewall hands over once the standby is back.
3. The active firewall is updated.
4. The firewall that was active before becomes active again.

If the standby fails a step, the run stops before touching the active firewall.

## Updating firewalls with portitor-manager

On the manager's machine, run `./install.py` from the new release. It updates the
firewalls the manager manages first, one at a time and the cluster secondaries
first, and then the manager itself.

## Old releases

A firewall older than 1.0.0 can't be updated directly to a later release. Update it
to 1.0.0 first, let it start once, and then update it to the release you want.
Portitor refuses an update that would skip that step, before it changes anything.
