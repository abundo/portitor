<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Why portitor-agent and portitor-config are separate

Every firewall runs two programs: **portitor-agent** (root, owns the system) and
**portitor-config** (the service user, owns the configuration, GUI, API, CLI and
NETCONF). This note records why they are split, and why portitor-config runs on
the firewall instead of on another computer.

## What the split is for: privilege and trust, not location

1. **Privilege separation.** Everything that faces people runs unprivileged:
   HTTP, sessions, logins (local, LDAP, TOTP), SSH and NETCONF, and parsing
   user-supplied files (nftables and wg-quick imports, bundles, backups). A
   bug there does not give root.
2. **One narrow, checked boundary.** Only a `fwconfig.Document` crosses to
   root. The agent trusts nothing in it: it runs `fwconfig.Validate` again,
   renders with pure functions, runs a preflight (`nft -c`) and then applies.
   The tree, confcheck, the builder, IPAM and the names and services all stay
   on the unprivileged side.
3. **Safety doesn't depend on the GUI.** Commit-confirm and rollback on
   timeout, `rollback.json` crash recovery, the HA gate and witness, DHCP lease
   replication and the boot-time policy all live in the agent. A portitor-config
   that crashes or hangs halfway through a commit still gets rolled back, and a
   cluster still fails over.
4. **One runtime API, several clients.** The agent's `/v1` API serves
   portitor-config, the `portitor` CLI over the root-only socket, the HA peer's
   agent (`/v1/ha`) and the update jobs. It is the firewall's interface, not the
   GUI's backend.

## Why portitor-config runs on the firewall

The wire would allow a remote portitor-config: HTTPS, a bearer token, a pinned
fingerprint and `agent_url`. The original idea was an agent with only an API
and the configuration GUI on another computer. The design chose a
**self-contained firewall** instead:

- A firewall or cluster must never need another machine to be configured,
  least of all during an outage. A central configuration host would need HA of
  its own. The cluster's two portitor-config instances already provide that
  (the replica's copy, promotion).
- **portitor-manager** is the central piece. It adds firewalls, proxies each
  one's portitor-config at `/fw/<name>/` and can act as a witness. It
  aggregates self-contained firewalls and holds none of their configuration.

As a result, code now assumes that portitor-config runs on the same host as
its own agent:

- `runRole`: primary or replica, decided by the agent at `agent_url`.
- Maintenance runs and the switchover (`web/maintenance.go`).
- The SNMP AgentX socket (`fwconfig.SNMPAgentXSocket`), which is local.
- The `portitor` CLI, which runs portitor-config's commands by exec.
- `portitor-config bootstrap` at first boot.
- One configuration is one firewall and its HA secondary (`prepareFirewall`).

## If a remote portitor-config is wanted again

This is a refactor, not a setting:

- Role detection and maintenance must work without "own agent".
- AgentX and the CLI's exec must move behind the API.
- The replica's HA logic needs a new home.

It also gives up the self-contained firewall. A cheaper middle option: keep
portitor-config on each firewall and run it headless (API and CLI only, GUI
off), with portitor-manager as the only GUI.
