<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# portitor-manager's host as a firewall

Status: decided 2026-12-13 (option A). Built: parts 1 and 2 (the setup role, the portal listing its host, bootstrap's manager profile: `--manager-port`, `--portal`).

## Problem

portitor-manager (the portal) runs alone on its host: no agent, no ruleset, no
SNMP, a certificate made at install, and updates only by `install.py` by hand.
An installation needs:

- the host locked down: nftables, everything not needed blocked;
- monitoring of the manager by SNMP;
- a certificate the browsers trust, imported or from ACME;
- SSH and SNMP to both hosts of a firewall cluster from the LAN, though they
  sit on MGMT;
- updates from the GUI, and the manager updated along with its firewalls.

A firewall already does all of these: the agent and the configuration tree
own them. Building them again inside portitor-manager would duplicate render,
agent and confcheck in a layer that does not own them.

## Decision

The manager's host is a firewall: the agent, portitor-config with a minimal
configuration (the host only, no virtual firewalls), and portitor-manager
beside them. Each feature is the firewall's, configured on that host:

| Need | Built from |
|---|---|
| Lockdown | The host's ruleset: input policy drop; the auto accepts, then rules for the manager GUI, SSH and SNMP from the management prefixes. Forward policy drop but the DNAT below. |
| SNMP | The host's `snmp` container (snmpd). The portal's own state through AgentX (as `web/snmp_agentx.go`) is a later step. |
| Certificate | The host's `certificates` list: import, generate, ACME, or ACME through a firewall's ACME proxy. portitor-manager takes one by name, as portitor-config's Settings does (`web/tlscert.go`). |
| SSH/SNMP to cluster hosts | DNAT on the host: an alias address on the LAN interface per cluster host (ports 22, 161 kept), or ports on the LAN address; masquerade towards MGMT. Configurable like any NAT rule. |
| Updates | Admin → Updates and maintenance runs on the host as on any firewall. The portal offers, after a cluster's run, to update its own host to the same release. |

## Parts to build

1. **Setup role `manager`** (`iso/portitor-setup.py`, replacing `web`): installs
   the agent and portitor-config as role `both` does, then portitor-manager.
   Ports: portitor-config's GUI and portitor-manager can't both have 443. Proposal:
   portitor-manager on 443 (what people open), portitor-config on 8444 bound to
   the management address, reached from the portal through a link (and later
   `/fw/<self>/`, the portal proxying its own host like any firewall).
   `bootstrap` gets a `--profile manager` making the locked-down default
   configuration (rules, NAT off, SNMP off).
2. **The portal lists its own host** as a firewall (added at setup without SSH:
   the fingerprints are local), so its GUI, Updates and certificates are one
   click away.
3. **Certificate for portitor-manager**: `manager.yaml` names a certificate of the
   host's configuration; the portal fetches it from its agent
   (`GET /v1/certificates/<instance>/<name>`), as portitor-config does, and
   reloads on renewal. Self-signed stays the default.
4. **Cluster access helper** (optional, GUI only): an action on an `ha-firewall`
   that writes the DNAT rules and aliases for its two hosts into the host's
   candidate (`userEdit`), so it is not typed by hand. The rules stay plain NAT
   rules afterwards.
5. **Updates of the manager**: portitor-manager's update offer after a cluster's
   maintenance run; `install.py` updates portitor-manager with the agent on such a
   host (it already installs both on role `both`).
6. **Existing `web`-role installs**: `install.py` installs the agent and
   portitor-config on a host that has only portitor-manager when asked
   (`--add-firewall-role`), moves portitor-manager off 443 only if the operator
   says so; otherwise they stay as they are. Docs say how.

## Open questions

- Port split (1): 443 for the manager and 8444 for the host's GUI, or the other
  way round?
- Alias addresses or ports as the default for the cluster access helper (4)?
- Should the portal proxy its own host at `/fw/<self>/` from the start?

## Out of scope

The portal's own state over SNMP (AgentX), and a common login for the portal and
its host's GUI.
