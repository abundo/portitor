<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Design: the Notification Center

Status: decisions N1-N7 made 2026-12-04 (see "Decisions" at the end). Phase 1
built 2026-12-04 (see "As built"), not yet tested on the lab; phase 2's
email, Signal and Telegram built 2026-12-04 (see "As built, phase 2", "As
built, Signal" and "As built, Telegram"); WhatsApp not built.

## Goal

1. One place where everything that happens on a firewall is seen: events,
   alarms and the logs, filtered by severity, source, virtual firewall,
   firewall, time and text.
2. Alarms that stay until someone has dealt with them: acknowledged, cleared,
   or both, chosen per kind of event.
3. Phase 2: the same events sent to people: email first, then Signal,
   Telegram and WhatsApp.

Not goals: a log search engine over months of data, metrics or graphs, and
collecting other hosts' logs.

## What there is today

- Logs are rings in the agent's memory (`logring.go`): the agent log, packet
  log, DNS query log, IDS alerts (`GET /v1/logs`, `/v1/ids/alerts`), shown in
  the bottom log panel (`useLogPanel`). A restart loses them.
- Alarm-like conditions each have their own place: integrity findings (journal
  `portitor-integrity`, `GET /v1/integrity`), HA failover and fencing
  (`/v1/ha`), ACME renewal failures, DHCP client and IPsec state, a commit that
  failed or rolled back, the replica *not copied*, maintenance runs, directory
  sync. None is kept with a state, none can be acknowledged.
- Toasts are copied into the log panel's Agent log tab, in the browser only.

## The model

An **event** (`agentapi.Event`):

| Field | |
|---|---|
| `id` | the journal cursor (opaque, increasing per firewall) |
| `time` | |
| `kind` | registered name, e.g. `integrity.changed`, `ha.failover`, `acme.renew-failed`, `commit.failed` |
| `severity` | `info`, `warning`, `error`, `critical` |
| `firewall`, `instance` | `instance` empty for the firewall itself |
| `key` | for an alarm: what it is about (a file, a certificate, an interface), so a repeat updates the alarm instead of raising another |
| `message`, `details` | text, and a flat string map |
| `action` | `raise`, `clear`, `ack` (alarms), empty for a plain event |
| `user` | who acknowledged or cleared |

An **alarm** is the state of `(firewall, kind, instance, key)`: raised, at
what severity, how many times, acknowledged by whom, cleared or not.

**Kinds are registered in code** (`internal/events`, a table like
`fwconfig.Applications`): name, default severity, and default alarm mode:

- `none`: a plain event, no state.
- `clear`: an alarm that goes away when its condition does (an interface's
  carrier, a peer heard again).
- `ack`: an alarm that stays until acknowledged (a failover happened).
- `ack-and-clear`: stays until both cleared and acknowledged (an integrity
  finding).

The admin may override severity and mode per kind in the tree (N3):

```
notifications {
    event integrity.changed { severity critical; alarm ack-and-clear; }
}
```

`notifications event` is a global list (`web/globals.go`), its key a leafref-like
enumeration of the registered kinds (a YANG `enumeration` generated from the
table, held together by a test as `TestApplications` does). The builder copies
the overrides into `fwconfig.Document.Events`, so the agent applies them when it
raises.

## Persistence: journald plus the open alarms (N1)

Every event is a journal entry, written by the agent through journald's native
protocol (`/run/systemd/journal/socket`, no cgo) with its fields:
`MESSAGE`, `PRIORITY` (from severity), `SYSLOG_IDENTIFIER=portitor-event`,
`PORTITOR_EVENT=<kind>`, `PORTITOR_INSTANCE`, `PORTITOR_KEY`,
`PORTITOR_ACTION`, `PORTITOR_USER`, `PORTITOR_DETAILS` (the details as a JSON
object).

- History is the journal: rotation, size limits and storage are journald's;
  rsyslog forwards events to the syslog servers like any other entry.
- Reading is `journalctl -o json SYSLOG_IDENTIFIER=portitor-event` with field
  matches and `--after-cursor`, by the agent (root). The journal's cursor is the
  event's id, so the GUI polls with `after` as it does the rings.
- **The open alarms** are also kept in `<state_dir>/alarms.json` (written on each
  change, by rename): the journal is append-only, and rotation may drop the
  `raise` of an alarm still open. On start the agent reads the file; the journal
  is history, the file is state. An alarm closed (cleared and, if its mode asks,
  acknowledged) leaves the file.
- Persistent journal: the ISO makes `/var/log/journal`; `install.py` makes it too
  (and restarts journald once), so a plain Debian install keeps events over a
  reboot. A journald drop-in raises the rate limit for the agent's unit, so a
  burst of events is not dropped.

portitor-config's own events (commits, replication, maintenance, directory
sync, logins refused) are sent to its firewall's agent (`POST /v1/events`), so
there is one journal and one alarm file per firewall, and portitor-config needs
no journal access. On an HA pair each host keeps its own; the GUI merges.

## Producers

One function on the agent, `events.Raise(kind, instance, key, msg, details)`,
`Clear(kind, instance, key)`, `Event(...)`. Phase 1 moves these to it:

| Kind | Source | Mode |
|---|---|---|
| `integrity.changed` | `integrity*.go` (its journal alert becomes the event) | ack-and-clear |
| `ha.failover`, `ha.fenced`, `ha.peer-lost`, `ha.witness-lost` | HA manager | ack / clear |
| `apply.failed`, `apply.rolled-back` | `apply.go`, commit-confirm | ack |
| `acme.renew-failed` | `acme.go` | clear |
| `dhcp-client.no-lease` | DHCP client | clear |
| `link.down` | `linkwatch.go`, enabled interfaces only | clear |
| `ipsec.down`, `bgp.down`, `ospf.down` | status pollers, peers configured | clear |
| `iplist.failed`, `dnsblocklist.failed`, `ids-ruleset.failed` | downloads | clear |
| `disk.full` | `host.go`, above a threshold | clear |
| `commit.failed`, `replica.not-copied`, `maintenance.failed`, `directory.sync-failed`, `login.locked` | portitor-config | ack / clear |
| `gui.error` | toasts of error level, posted by the browser (N6) | none |

IDS alerts stay their own log; one rule's alert is not an alarm unless asked
(phase 2, a notification rule on `ids.alert`).

## API

- Agent: `GET /v1/events?after=&kind=&instance=&severity=&since=&until=&limit=`,
  `GET /v1/alarms`, `POST /v1/events` (portitor-config's own, the token),
  `POST /v1/alarms/ack` and `/clear` (key, user). Both GETs on the local socket
  too, so `portitor show events` and `portitor show alarms` come free.
- portitor-config: `GET /api/events`, `GET /api/alarms` merged from every firewall
  (`fromAll`), filtered per tenant (`filterEvents`: an instance admin sees their
  VFs' events and none of the firewall's); `POST /api/alarms/ack`, `/clear`:
  instance admins for their VFs, global admins for all (`routePolicy`
  `instanceAdmin`).
- State tree: `system alarm` (config false), so SNMP and NETCONF read the open
  alarms; ack and clear are YANG actions on it (`registerAction`), so the CLI's
  `tools` and NETCONF have them.

## GUI (N4)

- Top-level menu **Notifications**, below Firewall:
  - **Alarms**: the open alarms (DataGrid; severity, kind, VF, firewall, first and
    last time, count, state), Acknowledge and Clear on a selection; closed ones
    behind a switch.
  - **Events**: the history, filtered by severity, kind, VF, firewall, time range
    and text; paged backwards through the cursor.
  - **Logs**: the existing logs (agent, packet, DNS queries, IDS alerts), each
    with its own filters and the common ones.
  - **Settings**: the per-kind overrides (`notifications event`); in phase 2 the
    targets and rules.
- Header: a bell with the count of unacknowledged alarms, worst severity its
  colour, a click goes to Alarms. Polled with the deploy store's status.
- The bottom log panel stays (N4) and gets an Events tab.

## Phase 2: sending (N7)

In the tree, global, written by global admins:

```
notifications {
    target ops-mail { email { to [ ops@example.org ]; } }
    target oncall   { telegram { bot-token <secret>; chat-id ...; } }
    rule critical-to-oncall { severity critical; kind [ ... ]; instance [ ... ]; target [ oncall ]; }
    smtp { server ...; port 587; tls starttls; user ...; password <secret>; from ...; }
}
```

- portitor-config on the firewall sends (N5), never a replica (`isReplica`);
  it follows the events of its firewalls (`GET /v1/events?after=`, its cursor
  per firewall in `records`, so nothing is sent twice after a restart and
  nothing lost) and matches the rules.
- Per target: a queue with retries, rate limited, a digest when a burst passes
  the limit; a failure is itself an event (`notify.failed`), never sent to the
  target that failed.
- `test` is a YANG action on a target.
- Email first (net/smtp with STARTTLS / implicit TLS); then Telegram (bot API),
  Signal (signal-cli REST, a server the admin runs), WhatsApp (Cloud API).
- Secrets `px:secret`.

## Phase 1 steps

1. `internal/events`: the kinds table, the event type, the journal writer
   (native protocol) and reader (`journalctl -o json`), the alarm state as pure
   functions over events; tests.
2. Agent: `alarms.json`, the routes, the overrides from the document; producers
   moved one by one (integrity first).
3. YANG `notifications event`, the builder, confcheck; state `system alarm` and
   its actions; SNMP numbers.
4. portitor-config: its own events through the agent, `/api/events`,
   `/api/alarms`, tenancy, `routePolicy`, `TestViewerRole`/`TestTenancy`.
5. GUI: menu, pages, bell, log panel tab, error toasts posted.
6. `install.py`: persistent journal, journald rate-limit drop-in.
7. `docs/notifications.md`, AGENTS.md (layout, invariants).

## As built

Where this differs from the sections above, it holds.

- Details are one journal field, `PORTITOR_DETAILS`, a JSON object.
- The types are `events.Event` and `events.Alarm` (agentapi aliases them):
  `fwconfig` imports `events` for the overrides' validation, and `agentapi`
  imports `render`, so `events` imports neither.
- `Store.Set` raises a condition's alarm only when it isn't open and clears
  it only when it is; `Store.ClearGone` clears the alarms of what is no
  longer configured. A nil `Store` records nothing (tests).
- The agent's conditions (`conditions.go`, every minute, raised when held at
  two checks in a row, not on an HA standby): `link.down` (enabled physical
  and VLAN interfaces, by carrier), `dhcp-client.no-lease` (IPv4 DHCP),
  `disk.full` (90 %), `bgp.down` (a session not Established, not shut down),
  `ospf.down` (a neighbour seen Full since the agent started that isn't any
  more), `ipsec.down` (a site-to-site tunnel that starts always, without an
  established IKE SA). The routing alarms are cleared as gone only when nothing
  runs that protocol, so a status read that fails once closes none.
- `ha.failover` is raised when this host opens at a term above 1 (not a
  pair's first active host); `ha.fenced` covers the fenced and stale states;
  `ha.peer-lost` and `ha.witness-lost` (the active host, with an external
  witness, 10 s without its vote) wait 30 s after the agent starts.
- `apply.failed`: an apply, the restore of a failed one, the apply at start
  and the applies again (delegated prefix, gate); `apply.rolled-back` only
  for a confirm timeout (a rollback asked for is no surprise).
- `acme.renew-failed`, `iplist.failed`, `dnsblocklist.failed`,
  `ids-ruleset.failed`: raised once at a failure, cleared by the next success
  or when the certificate or list is gone.
- The default instance's events have no instance (it is the firewall);
  `Agent.eventInstance` maps its name without a lock.
- portitor-config (`web/events.go`) posts through its own agent:
  `commit.failed` (the agents' check or an apply failed),
  `replica.not-copied` (a minute's check, two in a row),
  `maintenance.failed`, `login.locked` (the failure that blocks an address,
  GUI or SSH), `gui.error` (an error toast, at most one a second, from
  `/api/events/gui-error`). `directory.sync-failed` is registered but not
  raised yet.
- The state's list is `system alarms`; ack and clear are the firewall's
  actions `acknowledge-alarm` and `clear-alarm` (an action on a state list
  has no place in the schema). `/api/events/kinds` lists the kinds with the
  candidate's overrides, for the GUI.
- GUI routes: `/notifications` (Alarms), `/notifications/events`,
  `/notifications/logs` (the log panel embedded, sharing its lines; its
  polling counts its users), `/notifications/settings` (written as one PUT of
  the list; a select's default is the value `default`, as an item can't be
  '').
- journald: `deploy/journald/90-portitor.conf` (persistent, burst 20000 in
  30 s), installed by `install_journald`, journald restarted only when it
  changed and not in a chroot.

## As built, phase 2

- SMTP is a list, `notifications mail-server` (a target's `email
  mail-server` names one): a container's leaves at the top level would be
  mapped onto the host's row by sqlmap, and a list has no row. Security
  starttls (default, port 587), tls or none (a login refused without
  encryption, confcheck).
- `notifications target` (`enabled`, `email { mail-server, to }`, action
  `test`: sent at once with the asked datastore's settings, global admins)
  and `notifications rule` (ordered; `severity` the least, default warning;
  `kind`, `virtual-firewall` (the host's name for the firewall's own),
  `cleared` default true, `target`). A clear goes where `cleared` is on,
  whatever its severity; an ack never.
- The cursors are records' `NotifyCursors` (`notify.json`), this
  installation's alone; a firewall without one starts at its newest event,
  so nothing older is sent, after a promotion too.
- Batching per target for 30 s; a failed batch goes back in front, retried
  after 30 s doubling to 30 min; 1000 events at most per target, the dropped
  counted in the next message. `notify.failed` (kind appended) by target,
  raised on a failure and cleared by the next success.

## Decisions

- **N1** Events persist over restarts; journald is the base, with the open
  alarms in a state file beside it.
- **N2** Alarm state (ack, clear) exists.
- **N3** Whether a kind is an alarm, and how it closes, is configurable per kind.
- **N4** The bottom log panel stays.
- **N5** Notifications are sent from the firewall (portitor-config), not
  portitor-manager.
- **N6** Toasts are not stored, except errors.
- **N7** Targets in phase 2: email first, then Signal, Telegram, WhatsApp.

### As built, Signal (2026-12-04)

- `notifications target <name> signal { url number recipients }`, apart from
  `email`: confcheck refuses a target with both. Sent through a signal-cli REST
  API server (bbernhard/signal-cli-rest-api) the admin runs: `POST /v2/send`
  `{message, number, recipients}` (`notify.SendSignal`), from portitor-config's
  host, no redirect followed; the message is the mail's subject and body.
  Numbers in E.164, groups as `group.<id>`. No login: the server has none of its
  own; put it on a trusted network or behind a proxy.

### As built, Telegram (2026-12-04)

- `notifications target <name> telegram { bot-token chats }`; confcheck refuses
  a target with more than one of email, signal and telegram. The token is a
  `px:secret`. Sent by the Bot API's `sendMessage` (`notify.SendTelegram`,
  `POST https://api.telegram.org/bot<token>/sendMessage`, JSON `{chat_id, text}`,
  plain text, no parse mode so nothing in an event is read as markup), one
  request per chat, from portitor-config's host, no redirect followed. The text
  is the mail's subject and body, cut to 4096 characters. The token is in the
  URL, so errors are stripped of it (`url.Error` unwrapped, the token replaced).
  Chats: a numeric id (negative for groups) or `@channel`.
