<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# portitor-manager

**portitor-manager** manages several firewalls and firewall clusters from one place.
It runs on a machine of its own, and is optional: every firewall keeps its own
configuration and its own GUI, and works the same without it.

What it does today:

- **One place for the GUIs.** It lists your firewalls and clusters, shows whether
  each one answers, and opens each one's GUI in its window. A cluster is listed once, and
  is opened on whichever firewall is the primary now.
- **The witness of firewall clusters.** It is the third vote that lets a cluster fail
  over by itself. See [Firewall clusters](cluster.md#the-witness).
- **Updates.** `install.py` on the manager's machine updates every firewall it
  manages, and then the manager itself. The manager's own host is listed under
  *Admin → Firewalls* as *this host*; updated from its own GUI (Updates, or a maintenance
  schedule), it updates portitor-manager with it and never the other firewalls. The
  list there says when it is older than a firewall it manages, with a button to its Updates.

portitor-manager has its own users. Each firewall still asks for its own login when
you open it, and its own users and roles apply there. If portitor-manager is down,
open each firewall's GUI directly: nothing about the firewalls changes.

## Installing

From the [ISO](install.md), with the machine type *manager*. The setup asks for:

- the interface that reaches the firewalls, with DHCP or a static address;
- optionally a second interface, where users reach portitor-manager;
- the DNS servers, the time zone, and the password for the console user `portitor`.

The user `portitor` can then log in to portitor-manager with the same password.

The machine is a firewall too, locked down: it lets in only SSH, ping and the two
GUIs, and forwards nothing. portitor-manager is on port 443. The machine's own GUI
is on port 8444, and portitor-manager lists it on the first page under the
machine's host name. There you configure the machine itself: its interfaces,
rules, SNMP, certificates and updates. Users on the second interface reach
portitor-manager alone.

A manager installed from the ISO before this release runs portitor-manager alone.
After updating it, make it a firewall too from its console with
`portitor setup --convert-manager`. It keeps its addresses and certificate,
and asks for a password for its own GUI's user `portitor`. Run it from the console,
not over SSH: the network is handed over while it runs.

## Certificate

portitor-manager starts with a self-signed certificate, so browsers warn. To use
your own: in the machine's own GUI, import a certificate or get one from ACME, and
choose it under *Settings* as the GUI's certificate. portitor-manager serves the
same certificate within a minute and follows its renewals. Choose none to go back
to the self-signed one.

On an existing Debian 13 machine: `./install.py --manager` from a release, then
`sudo -u portitor portitor-manager createadmin <user>`.

## Network and internet access

portitor-manager's machine is an ordinary host with its own default route; no
firewall gives it one. With DHCP the gateway comes from the lease; with a static
address the setup asks for the default gateway.

It reaches the firewalls on their management addresses. It needs the internet only
for Debian's updates and its own.

Next to a firewall cluster, give it a router on the management network as its
gateway:

- Not a firewall's management address: that stays on its firewall and doesn't move
  when the other one takes over.
- Preferably not routed through the cluster either: as the
  [witness](cluster.md#the-witness) it must work when the cluster has trouble. If
  there is no other way, use the cluster's shared address.

## The first page

The first page shows a card for each firewall and firewall cluster, with its state.
Click a card to open that firewall's GUI in a tab of its own at the top; its X closes
it, and **+** lists the firewalls to open another. The **Manager** tab, always first,
is portitor-manager itself. Firewalls and clusters are added, changed and deleted
there, under *Admin → Firewalls*.

The host portitor-manager runs on, when it has a firewall configuration, has no tab of
its own and no card: *This host* in the Manager tab's menu shows its GUI there, and
*Firewalls*, first in that menu, or a click on the Manager tab, leads back. It has its
own login, like any firewall.

## Adding a firewall

*Admin → Firewalls*, *Add firewall*:

1. Enter the firewall's address and an SSH login: the user `portitor` and its password
   on a firewall from the ISO.
2. portitor-manager shows the firewall's SSH host key. Compare it with the firewall's
   own, and confirm it.
3. It logs in once, reads what it needs to reach the firewall's GUI safely, and logs
   out again. The SSH password isn't kept.
4. Give the firewall a name, and add it.

**From the firewall's setup:** a firewall installed as *managed* shows a **manager
string** at the end of its setup (`portitor setup --show-join` shows it again).
On the manager's machine, run `portitor setup --join` and paste it.

## Adding a firewall cluster

*Admin → Firewalls*, *Add firewall cluster*: give the cluster a name, then *Add* its primary
and its secondary as above. When both are added, portitor-manager sets up the cluster
and becomes its witness. See [Setting up a cluster](cluster.md#setting-up-a-cluster).

## Reaching a cluster's firewalls from the LAN

A firewall cluster's hosts are on the management network. To let the users on
portitor-manager's LAN reach each of them by SSH and SNMP, open the cluster under
*Admin → Firewalls* and use *Access from the LAN*. It maps ports of
portitor-manager's LAN address to each firewall:

| | SSH | SNMP |
|---|---|---|
| primary | 2201 | 16101 |
| secondary | 2202 | 16102 |

For example `ssh -p 2202 portitor@<manager address>` reaches the secondary. Change
the ports there (for a second cluster, other ones), or set them all to 0 to remove
the access. *Write rules* adds NAT rules to this machine's own configuration and
commits them; you see them in its GUI under NAT. Writing again replaces them.

From the console: `sudo -u portitor portitor-manager cluster-access <cluster>`,
with `--ssh` and `--snmp` for other ports.

## The cluster witness page

*Admin → Cluster witness* lists the clusters this portitor-manager is the witness of. Clusters
set up from *Add firewall cluster* are added for you. For a cluster set up another
way, copy the *Witness string* from the cluster's primary (*Admin → Firewalls*) and
add it here.

A cluster has exactly one witness. Don't add the same cluster to two
portitor-managers.

## Users

portitor-manager's users are its own, separate from the firewalls' users. There is
no user until you make one: the ISO makes `portitor`, and `sudo -u portitor
portitor-manager createadmin <user>` makes another user or resets a password.

## Configuration file

`/etc/portitor/manager.yaml` holds what portitor-manager needs to start:

| Key | Default | |
|---|---|---|
| `bind` | `127.0.0.1:8080` | The address and port it listens on. |
| `tls_cert`, `tls_key` | | Serve HTTPS directly. Without them, put a TLS reverse proxy in front. |
| `tls_follow` | | A file with a certificate chain and its key to serve instead of `tls_cert` while it is there. The setup points it at the certificate chosen in the machine's own GUI. |
| `data_dir` | `/var/lib/portitor-manager` | Where it keeps its configuration. The files hold secrets: keep them private. |
| `ssh_listen` | | Serve the configuration CLI over SSH, for example `:2222`. |

Before 1.1.0 portitor-manager was named portitor-web, and its file was
`/etc/portitor/web.yaml`. An update moves it.

On each firewall that portitor-manager manages, add the manager's address under
`trusted_proxies` in `/etc/portitor/config.yaml`, so that the firewall's login limits
count each user's own address. A firewall installed from the ISO as *managed* already
has it.

## Commands

As the service user (`sudo -u portitor ...`) on the manager's machine:

```
portitor-manager createadmin <user>              # make a user, or reset their password
portitor-manager check                           # does each firewall answer?
portitor-manager list-firewalls                  # the firewalls it manages
portitor-manager add-witness <witness string>    # be the witness of a cluster
portitor-manager cli                             # its configuration CLI
```
