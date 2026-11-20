<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Command line and NETCONF

The whole configuration can be read and changed from a command line, on the console
or over SSH, in the style of Nokia SR Linux, and by NETCONF. The commands follow the configuration's
YANG model, so every setting the GUI has is there, by the same names. The CLI and the
GUI work on the same configuration: what you commit in one is in the other.

## Starting it

- **On the console** (or an SSH login to the firewall's own shell):
  `portitor-config cli` as `portitor` (the console login of a firewall installed from
  the ISO, and the service user), or `sudo -u portitor portitor-config cli` as another
  user. You are the console admin and may change everything.
- **Over SSH**, with a GUI user's name and password: set `ssh_listen` in
  `/etc/portitor/config.yaml` (for example `ssh_listen: ":2222"`), restart
  Portitor, open the port with an input rule, and run
  `ssh -p 2222 admin@<firewall>`. A user with two-factor login is asked for the
  code. The port is separate from the firewall's own SSH (port 22), which stays the
  Linux login.

A user sees and changes what they may in the GUI: global admins everything, global
viewers everything read-only, and an instance admin their virtual firewalls (and
reads the shared hosts, lists and services). Secrets (keys, passwords) can be set but
are never shown.

## Modes

The CLI starts in **running** mode, where it shows what the firewall runs. To make
changes, enter **candidate** mode with `configure` (short for `configure candidate`;
`configure running` goes back):

```
--{ running }--[  ]--
admin@fw# configure

--{ candidate shared default }--[  ]--
admin@fw#
```

The line above the prompt shows the mode and where you are in the tree. The candidate
is shared by all CLI sessions; it starts from the configuration as it stands, edits
made in the GUI included.

## Paths and values

The tree is the YANG model's, grouped by function. The firewall's host (the default
virtual firewall) is the top level, and `hostname` is its name; `virtual-firewall
<name>` is a virtual firewall, with the same groups below it:

```
hostname fw1
interface <name> { type physical ... }
interface-zone <name> { }
dns-resolver { servers [ ] from-dhcp }
dns-server { upstream forwarders [ ] query-log { } zone <name> { } blocklist <name> { } }
dhcp-server { enabled domain-name lease-time }
ntp { enabled server <address> { } allow [ ] }
snmp { enabled community user <name> { } }
log { drops [ ] invalid [ ] auto [ ] }
firewall {
    rules { rule <id> { } }
    rate-limit { rate <name> { } }
    nat { rule <id> { } }
    nat64 { enabled prefix pool4 [ ] }
}
routing {
    vrf <name> { }
    static {
        route <prefix> { next-hop <gateway> { } interface <name> { } }
        vrf <name> { route <prefix> { } }
    }
    bgp { autonomous-system peer-group <name> { } neighbor <address> { peer-as } vrf <name> { } }
    ospf { interface <name> { } vrf <name> { } }      OSPFv2 (IPv4)
    ospf3 { interface <name> { } vrf <name> { } }     OSPFv3 (IPv6)
    isis { interface <name> { } vrf <name> { } }
    bfd { interface <name> { } }
    vrrp { router <interface> <vrid> { } }
    policy-route <id> { }
    prefix-list <name> { }  as-path-list  community-list  route-map
}
ipam { prefix <prefix> { } address <address> { } vrf <name> { prefix address } }
vpn { wireguard <interface> { peer <name> { } } openvpn <interface> { } }
certificates { certificate <name> { } acme { proxy { } policy <name> { } } }
dns-update <name> { }
```

A block's `vrf <name>` is that VRF's: BGP is one process with the VRFs inside it;
OSPF, OSPFv3 and IS-IS are a process per VRF, and an interface is in the block of its
VRF. A WireGuard or OpenVPN interface is an `interface` (its addresses, MTU, VRF,
zones) with its keys, port, peers or server under `vpn`, by its name.

At the top only: `settings`, `link <name>`, `task <name>`, `system { firewall <name> }`
(the firewalls), `objects` (`host`, `address-list`, `ip-list`, `service`,
`port-name`, `folder`), `aaa` (`user`, `role`, `directory { server role-map }`), the
firewall's syslog servers (`log syslog-server`), CAs (`certificates authority`) and
DNS templates (`dns-server soa-template`, `dnssec-policy`, `template`).

**Paths of 1.0.0** are taken until 1.2.0, with a warning naming the new path:
`instance <name>` is `virtual-firewall <name>` (the host's own: leave the step out),
`rule 7` is `firewall rules rule 7`, `ntp-enabled true` is `ntp enabled true`, `bgp
red` is `routing bgp vrf red`, `ospf 3 main` is `routing ospf3`, `vrf red ipam-prefix
...` is `ipam vrf red prefix ...`, and so on. A static route was keyed by an id:
give it by its destination, `routing static route 10.0.0.0/8 next-hop 192.0.2.1`.

- A path to a leaf and a value sets it:
  `interface wan0 mtu 1500`
- A path to an entry or container goes there. Later paths are from there:

  ```
  interface wan0
  type physical
  addresses [ 192.0.2.10/24 2001:db8::10/64 ]
  ```

- `[ ... ]` sets all the values of a list (`addresses`, `in-interfaces`); a single
  value adds one.
- `/` starts a path from the top: `/ routing static route default next-hop 192.0.2.1`, `/ virtual-firewall guest routing static route default next-hop 10.5.0.254`.
- `exit` goes up one level, `exit all` to the top, `back` goes up one level too, but stops at the top instead of leaving the CLI.
- A value with spaces is quoted: `description "the uplink"`.

Going to an entry that doesn't exist creates it, in candidate mode. Names may be
shortened while they stay unambiguous (`virt guest int wan0`).

**?** lists what may follow, with a short help; **Tab** completes names, existing
entries and values (interface names where an interface is wanted, and so on).

## Commands

| Command | Does |
|---|---|
| `info [flat\|json\|detail] [path]` | shows the configuration here or at the path; `flat` as `set` lines, `detail` with defaults; in candidate mode the candidate, `info from running` what runs, `info from state` the state |
| `diff [flat] [path]` | shows the candidate's changes against what runs (`+` added, `-` removed) |
| `set <path> [value]` | sets a leaf or creates an entry, without going there |
| `delete <path> [value]` | deletes a leaf (back to its default), one value of a list, an entry or a container; it warns when other settings still name the entry |
| `rename <path> to <new key>` | renames an entry and what refers to it (rules, routes, zones naming an interface) |
| `move <path> first\|last\|before <id>\|after <id>` | reorders rules, NAT rules and policy routes |
| `commit stay\|now\|validate\|confirmed [seconds]` | commits the candidate (`now` also leaves candidate mode); `validate` only checks it; `confirmed` rolls back unless confirmed in time |
| `confirm`, `rollback` | confirms or rolls back a commit that waits for confirmation |
| `discard stay\|now` | drops the candidate's changes |
| `tools <path> <action> [<input> <value>]...` | runs an action of an entry (see [Actions](#actions)) |
| `tree [path]` | shows the model below here: names, keys and types |
| `show interface [name]` | the interfaces as they run: a table of every virtual firewall's (name, kind, admin and operational state, MTU, MAC, addresses), or a named one's detail with its counters; inside a virtual firewall, its own |
| `show deployments`, `show api <path>` | shows the commits, or the answer of a GET of the API (`show api /api/agent/status`); the version is `info from state / system version`. `show` takes only these reports; the tree is `info`'s |
| `pager [on\|off]` | long output in a terminal is shown a screen at a time (Space: next screen, Enter: next line, `q`: stop); `pager off` shows it all at once for this session |
| `<command> \| grep [-iEFvwx] [-A n] [-B n] [-C n] <pattern>` | keeps the lines of the output that match the regular expression (`-i` ignoring case, `-v` those that don't, `-F` a fixed string, `-w` whole words, `-x` whole lines, `-E` accepted: the expressions are extended ones; `-A`, `-B`, `-C` add n lines of context after, before or around each match, groups apart separated by `--`); stages chain: `info flat \| grep wan0 \| grep -v mtu` |
| `<command> \| wc [-lwmc]` | counts the output's lines (`-l`), words (`-w`), characters (`-m`) or bytes (`-c`); without options lines, words and bytes: `info flat \| grep wan0 \| wc -l` |
| `pwc`, `help`, `quit` | where you are, the commands, log out |

## Actions

Some things are done rather than set: a WireGuard interface's new keys, a
certificate made or renewed, an IP list downloaded now. They are actions of an
entry, run with `tools`, its path, the action and its input:

```
tools vpn wireguard wg0 rekey
tools vpn wireguard wg0 next-free
tools interface lan5 move-to instance guest
tools certificates certificate web generate domains [ fw.example.com ] days 365
tools certificates certificate le renew
tools objects ip-list spamhaus update
tools objects ip-list spamhaus schedule schedule "0 */6 * * *"
tools task backup run
```

`?` after the entry lists its actions, and after the action its input. A leaf-list
takes its values in `[ ]` or one at a time. What an action answers is shown as
leaves (`public-key ...`).

| Action | Of | Does |
|---|---|---|
| `rekey` | vpn wireguard | new key pair; its peers need the new public key |
| `next-free` | vpn wireguard | the next free peer addresses |
| `move-to instance <vf>` | interface | moves it, with its addresses and peers, to another virtual firewall |
| `chain` | certificate | what an imported certificate's chain says |
| `generate` | certificate | makes a self-signed certificate, or one signed by one of the firewall's CAs |
| `generate` | certificates authority | makes a self-signed CA |
| `renew` | certificate | orders an ACME certificate now |
| `next-free` | ipam prefix | the prefix's next free address |
| `update` | objects ip-list, dns-server blocklist | downloads the list now |
| `schedule schedule <cron>` | objects ip-list | adds a task that downloads it on schedule |
| `run` | task | runs the task now |

A change (`rekey`, `move-to`, `generate`, `schedule`) edits the candidate, so it
needs candidate mode and a commit, like `set`. A view (`next-free`, `chain`,
`next-free`) reads the mode's configuration, and an operation (`renew`, `update`,
`run`) has the firewall do it now, in either mode. What gives a file (a WireGuard
peer's or OpenVPN client's config, a certificate download, a virtual firewall's
bundle) is the GUI's alone.

## State

What the firewall runs and sees is under `state` in each virtual firewall, and
`system` at the top: interfaces with their state, addresses and counters, the
routes, WireGuard peers, the daemons, DHCP leases (client and server), ARP/ND and
LLDP neighbours, each rule's and rate limit's traffic, BGP, OSPF and IS-IS
(neighbours, interfaces, areas), VRRP routers, BFD peers, NTP sources, NAT64 sessions
and OpenVPN clients, and the firewall and machine (version, the commit it runs, a commit
waiting for confirmation, memory, CPU, load, disks, and a firewall cluster's state).
It is read-only and read from the firewalls when shown:

```
info from state / state interfaces
info from state / virtual-firewall guest state interfaces
info from state / system
state
info
```

Going into `state` (in running mode) shows the state there with a plain `info`. You
see the state of the virtual firewalls you may read; `system` is for global
admins and viewers. `system errors` says what could not be read (a firewall
that doesn't answer).

## Committing

`commit` checks the candidate against the model (types, required settings, names that
must exist), writes it into the configuration and deploys it as the GUI's commit
does, with the same confirm window from Settings. If the deploy fails, the
configuration is left as it was and the candidate keeps your changes.

The GUI and the CLI share the configuration: an edit saved in the GUI but not
committed is also committed by a commit from the CLI, as it is by a commit from the
GUI.

## Pasting and scripts

`info` output can be pasted back: a line ending in `{` goes into the entry, `}` comes
back out. `info flat` writes `set / ...` lines that work from anywhere.

Without a terminal, the CLI runs the lines it is given and stops at the first error:

```
ssh -p 2222 admin@fw 'configure; interface lan0 mtu 9000; commit now'
portitor-config cli < changes.txt
```

## NETCONF

The same SSH port serves NETCONF (RFC 6241) as the `netconf` subsystem, to the same
users with the same rights:

```
ssh -p 2222 -s admin@fw netconf
```

or, from Python, `ncclient.manager.connect(host="fw", port=2222, username="admin",
password=...)`. The model is the same YANG, namespace `urn:portitor:config`; a client
gets the modules with `<get-schema>` (RFC 6022).

- The **candidate** is the CLI's, shared; **running** changes only by a commit, as on
  SR Linux (no `:writable-running`).
- `<edit-config>` to the candidate with every operation (`merge`, `replace`,
  `create`, `delete`, `remove`) and `default-operation`; an edit is all or nothing.
  `yang:insert` places rules and other ordered entries. A replace that leaves out a
  secret keeps the secret, since a client can't read it back.
- `<get-config>` with subtree filters; `<get>` is running with the state (config
  false: each virtual firewall's `state` and `system`). Secrets are left out.
- `<commit>`, with `<confirmed/>` and `<confirm-timeout>` (600 s by default): a plain
  `<commit/>` while one waits confirms it, `<cancel-commit/>` rolls it back. A plain
  commit applies at once, without Settings' confirm window.
- `<action>` (RFC 7950) runs the [actions](#actions): the path to the entry, and
  innermost the action with its input, on the candidate. The reply holds the output,
  or `<ok/>`:

  ```xml
  <action xmlns="urn:ietf:params:xml:ns:yang:1">
    <vpn xmlns="urn:portitor:config">
      <wireguard><interface>wg0</interface><rekey/></wireguard>
    </vpn>
  </action>
  ```
- `<validate>`, `<discard-changes>`, `<copy-config>` to the candidate (from running
  or an inline config), and `<lock>`/`<unlock>` on candidate and running. A lock
  keeps the CLI's sessions out too, and goes when its session ends.
