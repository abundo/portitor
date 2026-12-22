<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Command line and NETCONF

The whole configuration can be read and changed from a command line (console or SSH,
in the style of Nokia SR Linux) and by NETCONF.

- Every GUI setting is there, by the same names.
- CLI and GUI share one configuration.

## Starting it

- **On the console** (or an SSH login to the firewall's own shell):
  `sudo portitor cli`. You are the console admin and may change everything.
- **Over SSH**, with a GUI user's login:
  1. Set `ssh_listen` in `/etc/portitor/config.yaml` (e.g. `ssh_listen: ":2222"`).
  2. Restart portitor-config.
  3. Open the port with an input rule.
  4. Run `ssh -p 2222 admin@<firewall>`. Two-factor users are asked for the code.

  Port 22 stays the Linux login.

Access is as in the GUI:

- global admins: everything
- global viewers: everything, read-only
- audit users: everything, the users, roles and directory too, read-only
- virtual firewall admins: their virtual firewalls, and the shared objects read-only

Secrets can be set but are never shown.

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

`info` shows the configuration of the mode you are in, from where you are or at a path;
`show config` is the same command:

```
show config
show config flat interface eth0
show config from running
```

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

- A block's `vrf <name>` is that VRF's settings. An interface is in its VRF's block.
- A WireGuard or OpenVPN interface is an `interface` (addresses, MTU, VRF, zones).
  Its keys, port, peers or server are under `vpn`, by interface name.

At the top only:

- `settings`, `link <name>`, `task <name>`
- `system { firewall <name> }`: the firewalls
- `objects`: `host`, `address-list`, `ip-list`, `service`, `port-name`, `folder`
- `aaa`: `user`, `role`, `directory { server role-map }`
- `log syslog-server`: the firewall's syslog servers
- `certificates authority`: CAs
- `dns-server soa-template`, `dnssec-policy`, `template`: DNS templates

**Paths of 1.0.0** are no longer taken since 1.2.0; use the new ones:

| Old | New |
|---|---|
| `instance <name>` | `virtual-firewall <name>` (the host: leave the step out) |
| `rule 7` | `firewall rules rule 7` |
| `ntp-enabled true` | `ntp enabled true` |
| `bgp red` | `routing bgp vrf red` |
| `ospf 3 main` | `routing ospf3` |
| `vrf red ipam-prefix ...` | `ipam vrf red prefix ...` |
| static route by id | `routing static route 10.0.0.0/8 next-hop 192.0.2.1` |

