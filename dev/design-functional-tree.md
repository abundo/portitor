<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# The configuration tree grouped by function (1.1.0)

Status: proposal, for review before any code.

## Goal

The tree is grouped by function, as SR OS, SR Linux and OpenConfig group theirs.
Today the host (and each `instance`) has ~45 lists flat at its level and ~40
prefixed leaves (`dns-*`, `ntp-*`, `snmp-*`, ...) on its row; they move into
containers.

The rows (`models`, `px:table`/`px:column`), the builder, the document, render and
the agent stay as they are. `sqlmap` maps a non-presence container onto its
parent's row already (`settings`); the new mappings it needs are below.

## The tree

`# was:` is the 1.0.0 name, at the same level unless a path is given. A block
without `# was:` is new (a container) or unchanged. Leaves are shown only where they
move.

### Host level, and the same inside each `instance <name>`

```
hostname fw1                                # was: host-name
description ".."
interface <name> { .. }                     # unchanged but for its wg-*/ovpn-* leaves (vpn)
interface-zone <name> { .. }
static-neighbour <..> { .. }

dns-resolver {
    servers [ .. ]                          # was: resolver-servers
    from-dhcp true                          # was: resolver-from-dhcp
}

dns-server {
    upstream ..                             # was: dns-upstream
    forwarders [ .. ]                       # was: dns-forwarders
    forward-mode ..                         # was: dns-forward-mode
    allow-recursion [ .. ]                  # was: dns-allow-recursion
    dnssec-validation ..                    # was: dns-dnssec-validation
    dns64 true                              # was: dns64
    rate-limit ..                           # was: dns-rate-limit
    query-log {
        enabled true                        # was: dns-query-log
        clients [ .. ]                      # was: dns-query-log-clients
        names [ .. ]                        # was: dns-query-log-names
        types [ .. ]                        # was: dns-query-log-types
    }
    zone <name> { .. }                      # was: dns-zone
    blocklist <name> { .. }                 # was: dns-blocklist
    blocklist-allow [ .. ]                  # was: dns-blocklist-allow
    soa-template <name> { .. }              # was: dns-soa-template   (instance only)
    dnssec-policy <name> { .. }             # was: dnssec-policy      (instance only)
    template <name> { .. }                  # was: dns-template       (instance only)
}
dns-update <name> { .. }                    # unchanged (a client, not the server)

dhcp-server {
    enabled true                            # was: dhcp-enabled
    domain-name ..                          # was: dhcp-domain-name
    lease-time ..                           # was: dhcp-lease-time
    rate-limit ..                           # was: dhcp-rate-limit
}                                           # the subnets stay on ipam prefixes

ntp {
    enabled true                            # was: ntp-enabled
    server <address> { .. }                 # was: ntp-server
    allow [ .. ]                            # was: ntp-allow
    rate-limit ..                           # was: ntp-rate-limit
}

snmp {
    enabled true                            # was: snmp-enabled
    location ..                             # was: snmp-location
    contact ..                              # was: snmp-contact
    allow [ .. ]                            # was: snmp-allow
    community ..                            # was: snmp-community
    user <name> { .. }                      # was: snmp-user
}

log {
    drops [ .. ]                            # was: log-drops
    invalid [ .. ]                          # was: log-invalid
    auto [ .. ]                             # was: log-auto
}

firewall {
    rules {
        rule <id> { .. }                    # was: rule
    }
    rate-limit {
        rate <name> { .. }                  # was: rate-limit
    }
    nat {
        rule <id> { .. }                    # was: nat-rule
    }
    nat64 {
        enabled true                        # was: nat64
        prefix ..                           # was: nat64-prefix
        pool4 [ .. ]                        # was: nat64-pool4
    }
}

routing {
    vrf <name> { .. }                       # was: vrf (its ipam-prefix/ipam-address move to ipam)

    static {                                # the main table
        route <prefix> {                    # was: route <id> with destination <prefix>
            next-hop <address> { .. }       #      its gateway: metric, bfd, enabled, description
            interface <name> { .. }         #      its interface, without a gateway
        }
        vrf <name> {
            route <prefix> { .. }           # was: route <id> with vrf <name>
        }
    }

    bgp {                                   # was: bgp "" (the main table's)
        autonomous-system ..                # the local AS. was: asn
        peer-group <name> { .. }            # was: bgp-peer-group with no vrf
        neighbor <address> {                # was: bgp-neighbor "" <address>
            peer-as ..                      # was: remote-as (a number, internal or external)
        }
        vrf <name> {                        # was: bgp <name>
            autonomous-system ..            # was: asn
            peer-group <name> { .. }        # was: bgp-peer-group with vrf <name>
            neighbor <address> { .. }       # was: bgp-neighbor <name> <address>
        }
    }

    ospf { .. }                             # OSPFv2, IPv4, the main table's. was: ospf 2 ""
    ospf vrf <name> { .. }                  # a process of its own per VRF, nothing shared. was: ospf 2 <name>
        # each: area, router-id, ..; interface <name> { .. }  was: ospf-interface 2 <name>
    ospf3 { .. }                            # OSPFv3, IPv6. was: ospf 3 ""
    ospf3 vrf <name> { .. }                 # was: ospf 3 <name>

    isis { .. }                             # was: isis ""
    isis vrf <name> { .. }                  # was: isis <name>
        # each: interface <name> { .. }     was: isis-interface (by its interface's VRF)

    bfd {                                   # the VRF is the interface's
        detect-multiplier ..                # was: bfd-detect-multiplier
        receive-interval ..                 # was: bfd-receive-interval
        transmit-interval ..                # was: bfd-transmit-interval
        interface <name> { .. }             # was: bfd-interface
    }

    vrrp {                                  # the VRF is the interface's
        router <interface> <vrid> { .. }    # was: vrrp-router
    }

    policy-route <id> { .. }                # was: policy-route (the main table's, as today)

    prefix-list <name> { .. }               # was: prefix-list
    as-path-list <name> { .. }              # was: as-path-list
    community-list <name> { .. }            # was: community-list
    route-map <name> { .. }                 # was: route-map
}

vpn {
    wireguard <interface> {                 # an interface of kind wireguard, by its name
        private-key ..                      # was: interface X wg-private-key
        public-key ..                       # was: interface X wg-public-key
        listen-port ..                      # was: interface X wg-listen-port
        endpoint ..                         # was: interface X wg-endpoint
        keepalive ..                        # was: interface X wg-keepalive
        peer <name> { .. }                  # was: interface X wireguard-peer
        # actions rekey, next-free          was: interface X wg-rekey, wg-next-free
    }
    openvpn <interface> {                   # an interface of kind openvpn
        mode ..                             # was: interface X ovpn-mode
        port ..                             # was: interface X ovpn-port
        ..                                  # every ovpn-* leaf, without its prefix
    }
    # ipsec later
}

ipam {
    prefix <prefix> { .. }                  # was: ipam-prefix
    address <address> { .. }                # was: ipam-address
    vrf <name> {                            # the VRF's own IPAM
        prefix <prefix> { .. }              # was: vrf <name> ipam-prefix
        address <address> { .. }            # was: vrf <name> ipam-address
    }
}

certificates {
    certificate <name> { .. }               # was: certificate
    acme {
        proxy {
            enabled true                    # was: acme-proxy-enabled
            port ..                         # was: acme-proxy-port
            ca ..                           # was: acme-proxy-ca
            email ..                        # was: acme-proxy-email
            certificate ..                  # was: acme-proxy-certificate
        }
        policy <name> { .. }                # was: acme-proxy-policy
    }
}

state { .. }                                # unchanged (config false)
```

Leaving out `vrf <name>` is the main table, as SR OS's `router` is `"Base"`. BGP is
one process for every VRF, so its VRFs are inside it; OSPF, OSPFv3 and IS-IS are a
process per VRF sharing nothing, so the VRF names the process (`ospf vrf red`); BFD
and VRRP take the VRF of their interface. Several processes in one table (a name for
them) are for later; not `instance`, which is a virtual firewall.

An interface of kind wireguard or openvpn stays in `interface` (addresses, MTU, VRF,
zones, rules and every reference to it unchanged); its VPN settings are under `vpn`,
by the interface's name, made with the interface and removed with it.

### Top level only

```
settings { .. }                             # unchanged
instance <name> { .. }                      # unchanged (a virtual firewall, as above)
link <name> { .. }                          # unchanged
task <name> { .. }                          # unchanged

system {
    firewall <name> { .. }                  # was: firewall
    ..                                      # the state (config false), as before
}

objects {
    folder <id> { .. }                      # was: object-folder
    host <name> { .. }                      # was: host
    address-list <name> { .. }              # was: address-list
    ip-list <name> { .. }                   # was: ip-list
    service <name> { .. }                   # was: service
    port-name <name> { .. }                 # was: port-name
}

aaa {
    user <username> { .. }                  # was: user
    role <name> { .. }                      # was: role
    directory {
        server <name> { .. }                # was: ldap-server
        role-map <id> { .. }                # was: ldap-role-mapping
    }
}

log {
    syslog-server <name> { .. }             # was: syslog-server
}

dns-server {                                # the firewall's DNS templates
    soa-template <name> { .. }              # was: dns-soa-template
    dnssec-policy <name> { .. }             # was: dnssec-policy
    template <name> { .. }                  # was: dns-template
}

certificates {
    authority <name> { .. }                 # was: certificate-authority
}
```

The top level is also the host's level: its `log`, `dns-server` and `certificates`
are the same containers as the host's above, holding both.

## Decided

- 1.1.0, under `routing` (not `router`).
- `hostname`, not `host-name` (`px:was`, a 1.0.0 path taken with a warning).
- `vpn { wireguard openvpn }` at the host's and each instance's level, by interface
  name; IPsec later.
- Static routes keyed by prefix; 1.0.0 routes with the same destination and next
  hop are migrated to one, the lowest metric kept, with a warning. A route with a
  gateway and an interface is `next-hop <address> { interface <name> }`.
- The generic mechanism (`px:moved-from`, below).
- **Compatibility**: stored trees of 1.0.0 (candidate, kept commits, backups,
  bundles, replica copies) are migrated on read; CLI paths of 1.0.0 are taken with a
  warning until 1.2.0; the API (`/api/config`) and NETCONF take the new paths only.
  The SNMP numbers stay (the state is not regrouped).

## Mechanism

### `px:moved-from`

`px:was "<old name>"` renames a node in place. `px:moved-from "<old path>"` names
where a node was, relative to its data parent (the host or instance level, or the
top level). From it `internal/schema` builds one table per level, old name → new
path, which drives:

1. `groupByFunction`, a `datastore.Migrate` step after `hostToRoot` and
   `haToCluster`: moves each old key into its place in the JSON.
2. `MigrateIDPaths`: the kept ids' paths (`entry-ids.json`) the same way.
3. The CLI's `childOf`: an old name resolves to its new path, with a warning.

### What `sqlmap` needs besides containers

Most moves are a list or leaf into a container: nothing new. Four are not:

1. **The main table's block and its VRFs' from one table**: `routing bgp` and
   `static` (the container the rows with no VRF, its `vrf <name>` list the others,
   their neighbours, peer groups and routes under their VRF's block), and `ospf`,
   `ospf3`, `isis` (a list keyed by `vrf` whose key may be left out: the main
   table; `ospf` and `ospf3` the one table's rows by `version`). A `px:where` on
   the node, the column filled from the place on write.
2. **A list that names another list's entry**, no rows of its own, its children
   that entry's row (`px:same-row-as`): `ipam vrf <name>` (a VRF of `routing vrf`)
   and `vpn wireguard|openvpn <interface>` (an interface of that kind). It can be
   made only where the entry is; a rename follows, a delete takes it along.
3. **Static routes keyed by prefix**: a `route <prefix>` has no row; each
   `next-hop` or `interface` under it is one `routes` row (grouped by
   `destination`). The id leaf goes; ids stay in `entry-ids.json` by path.
4. **The optional key in the CLI** (`ospf { .. }` as well as `ospf vrf red { .. }`):
   a key leaf written as a keyword and value, left out for the main table
   (`px:key-keyword`, in `info` and in paths). The API path is `ospf=red`, the
   main table's `ospf=` .

## Open questions

None.

Decided: BGP's local AS is `autonomous-system` (was `asn`; SR OS, SR Linux) and a
neighbour's `peer-as` (was `remote-as`, still taking `internal`/`external`;
OpenConfig, the IETF BGP model, SR OS, SR Linux); `local-as` stays free for a
neighbour's override.
Decided: lists shown one entry per line as SR OS (`prefix-list "name" { .. }`);
`ospf3` is OSPFv3, `ospf` OSPFv2; a policy route that switches VRF is for later.

## What changes in the code

- `yang/`: containers, `px:moved-from`, `px:where`, `px:same-row-as`, the routes'
  grouping.
- `internal/schema`: the extensions; the per-level move table.
- `internal/datastore`: `groupByFunction`, `MigrateIDPaths`, tests on a 1.0.0 tree;
  copies format 4 (3 and 2 read).
- `internal/datastore/sqlmap`: the four mappings above, with tests.
- `internal/cli`: old paths through the move table; `docs/cli.md`.
- Paths in code: confcheck hooks (`hookFor`), action handlers (`handlerPath`,
  `TestActionHandlers`), `treeAccess`/`tenantTreeCheck`, `globalLists`, `adminLists`,
  `treeResource` paths, `web/state.go`, the bundle (`bundleShared`).
- `host-name` → `hostname` everywhere it is read (leafrefs `/host/name` stay).
- GUI: `treeApi`/`vfApi` paths and the leaves read from the host/instance row; the
  static routes page by prefix and next-hop.
- Docs and `iso/` scripts with CLI paths.

Size: larger than the host-at-root change, because of the four `sqlmap` mappings
(the routes' most of all). First step: a test that walks every schema path the code
names (hooks, actions, access, GUI paths) and fails on one the schema lacks.

## Progress

Done (uncommitted):

- `sqlmap`: leaves, leaf-lists and JSON lists in containers below an entry are
  its row's columns; lists in containers keep their parent row.
- `px:moved-from` (schema move table), `Migrate` (moves, and any `px:was`
  rename, in stored trees), `MoveIDPaths` (kept ids), CLI old paths with
  warnings (`movedChain`, `tools` too).
- The YANG regrouped: `dns-resolver`, `dns-server` (with `query-log`),
  `dhcp-server`, `ntp`, `snmp`, `log`, `firewall { rules rate-limit nat nat64 }`,
  `routing { vrf static bgp* ospf* isis* bfd vrrp policy-route policy lists }`,
  `ipam`, `certificates { certificate acme { proxy policy } authority }`,
  `objects`, `aaa { user role directory { server role-map } }`,
  `system { firewall }`; `instance` is `virtual-firewall`; `host-name` is
  `hostname`; BGP's `asn` is `autonomous-system`, `remote-as` `peer-as`.
- A virtual firewall's `firewall` leaf is gone (it runs on the
  configuration's firewall; `confview` sets every instance's `firewall_id`).
- Code, tests, the GUI, `dev/seed.sh`, the ISO setup and the cluster test.
- SNMP: the numbers kept (`oids.json` keys renamed); the MIB's names follow.

Since then (uncommitted):

- `interface kind` is `type` (`px:was`).
- `routing bgp { ... vrf <name> { } }`, `ospf`/`ospf3`/`isis [vrf <name>]`,
  `routing static [vrf <name>] route <prefix> { next-hop <gateway> interface <name> }`
  (`px:fixed`, `px:inherit`, `px:from-parent`, `px:from-parent-ref`,
  `px:parent-table`); the migration `routingGroups`; the CLI's 1.0.0 routing paths
  (`oldRouting`).
- `ipam vrf <name> { prefix address }` (`px:parent-via`).
- `vpn { wireguard <interface> { ... peer } openvpn <interface> { } }`
  (`px:same-row-as`); an interface of the type gets its entry (keys made) with it,
  and takes it along when deleted or retyped.
- Those tables are written through the tree only (`sqlmap.Adder` refuses them).
- `docs/cli.md`, `docs/vrf.md`, AGENTS.md, CHANGELOG.

Not tested by hand yet: the GUI pages (BGP, OSPF, IS-IS, static routes, BFD,
WireGuard, OpenVPN, DHCP, DNS, NTP, SNMP, NAT64, ACME proxy) against a running
server; they build and lint.
