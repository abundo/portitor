<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Notification Center

Everything a firewall has to tell you is in one place, under
**Notifications** in the menu:

- **Alarms**: what needs attention now. Examples: an interface without a
  carrier, a BGP session that is down, a certificate that couldn't be renewed,
  a cluster that failed over.
- **Events**: everything that happened, newest first: each alarm raised, gone
  and acknowledged, and events that need no answer.
- **Logs**: the logs that are also in the log panel at the bottom of the
  screen: the agent's log, logged packets, DNS queries, IDS alerts and the
  events.
- **Settings**: how each kind of event is kept.

The bell in the top bar shows how many alarms are not acknowledged yet. Its
colour is that of the worst one. Click it to go to the alarms.

## Alarms

An alarm is about one thing: an interface, a file, a certificate, a peer. If
the same thing goes wrong again while its alarm is open, no second alarm is
raised: the first one counts up, and shows when it was last raised.

How an alarm closes depends on its kind:

| Kept as | Closes |
|---|---|
| Alarm until gone | When the condition is gone: the interface is up again. |
| Alarm until acknowledged | When someone acknowledges it: a failover happened, and someone should know. |
| Alarm until gone and acknowledged | When both have happened, in either order: a changed file was put back, and someone has seen that it was changed. |
| No alarm | Never opens: the event is only in the history. |

**Acknowledge** says that you have seen the alarm. **Clear** closes it as if its
condition were gone. Use Clear for an alarm about something you have
removed in a way Portitor couldn't tell.

A global admin acknowledges and clears every alarm. The admin of a virtual
firewall can do it for that virtual firewall's alarms. A user who sees only
some virtual firewalls sees only their alarms and events, and none of the
firewall's own.

Conditions are checked every minute. An alarm is raised only when its
condition holds at two checks in a row, so a cable moved for a few seconds
raises nothing. On a cluster's standby, its interfaces, DHCP leases and
routing sessions are not checked: they belong to the active host.

## The kinds of events

| Kind | What it means | Kept as (default) |
|---|---|---|
| `integrity.changed` | A file that should not change has changed ([File integrity](integrity.md)) | gone and acknowledged |
| `ha.failover` | The cluster changed its active host | acknowledged |
| `ha.fenced` | This host is fenced from the cluster | gone |
| `ha.peer-lost` | The cluster's other host is not heard | gone |
| `ha.witness-lost` | The cluster's witness is not heard: failover is by hand only | gone |
| `apply.failed` | A configuration could not be applied | acknowledged |
| `apply.rolled-back` | A commit was not confirmed in time and was rolled back | acknowledged |
| `acme.renew-failed` | A certificate could not be issued or renewed | gone |
| `dhcp-client.no-lease` | An interface's DHCP client has no lease | gone |
| `link.down` | An enabled interface has no carrier | gone |
| `ipsec.down` | An IPsec tunnel that starts always is down | gone |
| `bgp.down` | A BGP session is not established | gone |
| `ospf.down` | An OSPF neighbour is lost | gone |
| `iplist.failed` | An IP list could not be downloaded | gone |
| `dnsblocklist.failed` | A DNS blocklist could not be downloaded | gone |
| `ids-ruleset.failed` | The IDS ruleset could not be downloaded | gone |
| `disk.full` | A filesystem is 90 % full | gone |
| `commit.failed` | A commit failed | acknowledged |
| `replica.not-copied` | The cluster's secondary has not copied the configuration | gone |
| `maintenance.failed` | A maintenance run failed ([Updates](updates.md)) | acknowledged |
| `login.locked` | Logins from an address are refused after too many failures | no alarm |
| `gui.error` | An error the GUI showed someone | no alarm |
| `notify.failed` | Notifications could not be sent to a target | gone |

Under **Notifications → Settings** a global admin changes a kind's severity,
and whether it is an alarm and how it closes. Then commit, as for any other
change. To change them in the CLI, in candidate mode:

```
set / notifications event link.down alarm none
set / notifications event disk.full severity critical
commit now
```

## Events and the journal

Every event is a line in the firewall's journal. The firewall keeps the
journal on disk, so events survive a reboot. Old ones go as the journal
fills. Each line has the syslog identifier `portitor-event` and these
fields:

| Field | |
|---|---|
| `PORTITOR_EVENT` | The kind |
| `PORTITOR_SEVERITY` | info, warning, error or critical (also the line's priority) |
| `PORTITOR_INSTANCE` | The virtual firewall; absent for the firewall itself |
| `PORTITOR_KEY` | What it is about |
| `PORTITOR_ACTION` | raise, clear or ack, for an alarm |
| `PORTITOR_USER` | Who acknowledged or cleared it, or whose action it was |
| `PORTITOR_DETAILS` | More, as JSON |

The [syslog servers](syslog.md) get these lines with the rest of the journal,
so a SIEM can alert on `portitor-event`. On the firewall,
`journalctl SYSLOG_IDENTIFIER=portitor-event` shows them.

The state shows the open alarms, `info from state / system alarms` in the
CLI, in the API, NETCONF and SNMP's PORTITOR-MIB. The firewall's
`acknowledge-alarm` and `clear-alarm` actions acknowledge and clear them:

```
tools system firewall fw1 acknowledge-alarm kind ha.failover
```

## Sending notifications

Portitor can send events to people, by email, Signal or Telegram. WhatsApp
comes later. Set it up as a global admin, and commit:

1. **Mail servers** (under **Admin → Mail**, for email): the SMTP server to send through: its name or
   address, its port, the security (STARTTLS on port 587, TLS on 465, or none
   for a relay on the local network), a login if it needs one, and the sender
   address.
2. **Targets** (under **Notifications → Settings**, as are the rules): where messages go, by email, Signal or Telegram (one per
   target).
   Email: a mail server, the sender address (the mail server's when left empty) and the addresses to send to. Signal: the URL of a
   [signal-cli REST API](https://github.com/bbernhard/signal-cli-rest-api)
   server you run (Signal has no API of its own), the number of the Signal
   account registered or linked on it, which messages come from, and the
   recipients: phone numbers in international form (`+46701234567`) or group
   ids as that server lists them (`group.<id>`). Telegram: the token of a
   bot you make with @BotFather, and the chats it sends to (see
   [Setting up Telegram](#setting-up-telegram)). **Test** sends a message now, with the target as saved, so you can
   try it before you commit.
3. **Rules**: which events go to which targets:
   - the least severity;
   - the kinds (empty: every kind);
   - the virtual firewalls (empty: every one; the host's name for the
     firewall's own events);
   - whether to send when an alarm is gone too.

   An event goes to the targets of every rule it matches. Acknowledgements
   are never sent.

A target's events are gathered for 30 seconds into one message, so a burst
(a cluster failing over, an interface going up and down) is one mail. When a
target can't be reached, its messages wait and are tried again, at longer
and longer intervals up to every 30 minutes. A `notify.failed` alarm is raised
while it fails. That alarm goes to the other targets, never to the one that
failed. At most 1,000 events wait per target; beyond that the oldest go, and
the next message says how many.

### Setting up Signal

Signal has no service for sending messages from programs, so Portitor sends
through a signal-cli REST API server that you run on a host Portitor can
reach (not on the firewall itself). The server is a Signal account like the
app on a phone, and messages come from that account.

1. **Run the server**, for example with Docker:

   ```
   docker run -d --name signal-api --restart=always -p 8080:8080 \
     -v signal-cli:/home/.local/share/signal-cli \
     -e MODE=normal bbernhard/signal-cli-rest-api
   ```

   It has no login of its own. Keep it on a trusted network, or put it
   behind a proxy that only lets the firewall in.

2. **Give it an account**, in one of two ways:
   - *Link it to an existing Signal account* (easiest): open
     `http://<server>:8080/v1/qrcodelink?device_name=portitor` in a browser,
     and scan the QR code in the Signal app under **Settings → Linked
     devices**. Messages then come from that phone's number.
   - *Register a number of its own* (a spare SIM or landline):
     `curl -X POST http://<server>:8080/v1/register/+46701234567`, then
     `curl -X POST http://<server>:8080/v1/register/+46701234567/verify/<code>`
     with the code Signal sends by SMS. Signal may ask for a captcha first;
     the server's documentation explains how.

3. **Find group ids**, if you want to send to a group the account is in:
   `curl http://<server>:8080/v1/groups/+46701234567` lists them. Use the
   `id` field, which starts with `group.`.

4. **Try it** from the server:

   ```
   curl -X POST http://<server>:8080/v2/send -H 'Content-Type: application/json' \
     -d '{"message":"test","number":"+46701234567","recipients":["+46709876543"]}'
   ```

5. **Add the target** in Portitor: under **Add target**, click **Signal**,
   and give the server's URL
   (`http://<server>:8080`), the account's number as From number, and the
   recipients. Then click **Test**.

A recipient who has never had a message from the account may see it under
message requests first.

### Setting up Telegram

Telegram sends through a bot: Portitor talks to Telegram's Bot API at
`api.telegram.org` over HTTPS, so portitor-config's host must reach the
internet on port 443. Nothing else needs to run.

The easiest way is the wizard: under **Add target**, click **Telegram**. It
takes you through the steps below: it checks the token, gives you the links
to the bot (they open in a new browser tab, which hands over to the Telegram
app), finds the chats that have written to it, and opens the new target's
form with the token and the chats you picked. Give it a name, save it, and
click **Test**. On a target already saved, **Set up with the wizard** under
Chats does the same; leave the token empty there to use the saved one. The steps, if
you'd rather do them by hand:

1. **Make a bot.** In Telegram, open a chat with **@BotFather** (the one with
   the blue check mark), send `/newbot`, and answer with a name (shown in
   chats, such as *Firewall fw1*) and a username ending in `bot` (such as
   `fw1_alerts_bot`). BotFather answers with the bot's **token**, such as
   `123456789:AAH...`. Anyone with the token can send as the bot: keep it
   secret, and send `/revoke` to BotFather if it leaks.

2. **Let the bot reach you.** A bot cannot start a chat. Pick one:
   - *Yourself*: open the bot (`t.me/<username>`) and press **Start**.
   - *A group*: add the bot to the group as a member, and send any message
     in the group, such as `/start@<username>`.
   - *A channel*: add the bot as an administrator of the channel, with the
     right to post messages, and post something.

3. **Find the chat id.** The wizard's **Look for chats** does this. By hand,
   open `https://api.telegram.org/bot<token>/getUpdates` in a browser (with
   the token in place of `<token>`) right after step 2. Find
   `"chat":{"id":...}`: that number is the chat id. A person's is positive,
   a group's negative, and a supergroup's or channel's starts with `-100`. A
   public channel can also be named by its `@name`. Telegram keeps these
   messages for 24 hours: if the list is empty, send the bot another message
   and look again. A bot with a webhook set has no such list. (If a group is
   upgraded to a supergroup, its id changes: find it again.)

4. **Add the target** in Portitor: under **Add target**, click **Telegram**,
   then **Fill in by hand** in the wizard, and give the bot token and the
   chats. Then click **Test**. The token is stored on the firewall and
   never shown again; leave the field empty to keep it when you change the
   target.

A message longer than Telegram allows (4,096 characters) is cut short; a
batch of many events then ends early, and the alarms are in the GUI.

Only events from after a rule exists are sent: nothing from before. The
firewall cluster's active portitor-config sends; the secondary sends nothing
while it is a copy.

In the CLI, in candidate mode:

```
set / notifications mail-server relay server smtp.example.org from fw@example.org
set / notifications target ops email mail-server relay
set / notifications target ops email to [ ops@example.org ]
set / notifications target oncall signal url http://10.0.0.5:8080
set / notifications target oncall signal number +46701234567
set / notifications target oncall signal recipients [ +46709876543 ]
set / notifications target chat telegram bot-token 123456789:AAH...
set / notifications target chat telegram chats [ -1001234567890 ]
set / notifications rule warnings target [ ops oncall chat ]
commit now
tools notifications target ops test
```
