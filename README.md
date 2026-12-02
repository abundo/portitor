<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Portitor

*Portitor* was a Roman customs officer who inspected everything that passed
through a port. The name is also a pun on network ports.

Portitor is a web GUI for a Linux nftables firewall, aimed mainly at home and small
office networks. It manages:

- firewall rules (input, forward, output) with named services, hosts and prefixes,
  address lists, interface zones and per-rule connection counters; NAT: masquerade,
  SNAT and port forwards with hairpin NAT; an existing nftables ruleset imported, a
  virtual firewall's ruleset exported
- rate limits (police or shape) and traffic shaping per interface (CAKE)
- a DNS server (BIND 9 stable from ISC's Debian repository; zones with DNSSEC,
  forward-only zones) and a DHCP server (Portitor's own, DHCPv4 and DHCPv6) with
  router advertisements
- WireGuard tunnels, for road warriors and site-to-site; client configs generated,
  wg-quick files imported
- an OpenVPN server for remote users (IPv4 and IPv6, UDP with TCP fallback): they log
  in with their password, as to the GUI (optionally a role's members only); its
  certificate from the certificate store
- a directory of users and roles, with OpenLDAP and Active Directory servers: a user the
  firewall doesn't have logs in through them (GUI and OpenVPN) and is copied in, with the
  roles their groups map to
- DHCP and DHCPv6 clients for the WAN link, with IPv6 prefix delegation: LAN
  addresses and router advertisements follow the delegated prefix
- DNS update: DNS records follow the WAN addresses, on your own nameserver (RFC 2136, TSIG)
  or at a DNS hosting provider (Cloudflare, Hetzner, deSEC, Loopia, GleSYS and more, via libdns)
- certificates: Let's Encrypt (ACME) certificates, renewed automatically: HTTP-01, with port 80
  open only while a challenge is answered, or DNS-01 through a DNS update client (internal
  names and wildcards; `_acme-challenge` CNAMEs followed); or a certificate imported with its key
- ACME proxy: an ACME server for internal hosts (certbot, Caddy, Traefik), which prove
  their names with HTTP-01 inside the network while the firewall gets their certificates
  by DNS-01, by policy (names and client prefixes); the DNS credentials stay on the firewall
- IP lists: CrowdSec decisions or downloaded blocklists, used as `@name` in rules
- BGP (FRR, off by default): neighbours and peer groups, networks, aggregates and
  redistribution, filtered with prefix lists, AS path and community lists and route maps
- OSPF (FRR, off by default): OSPFv2 (IPv4) and OSPFv3 (IPv6), areas (stub, NSSA),
  interfaces, area ranges, external summaries and redistribution, MD5 authentication
- IS-IS (FRR, off by default): IPv4 and IPv6 (multi-topology), levels 1 and 2,
  point-to-point and passive interfaces, default route and redistribution
- VRRP (FRR): VRRPv3 (IPv4 and IPv6) and VRRPv2, a gateway address
  shared by two or more firewalls
- BFD (FRR): fast failure detection on an interface, for static routes, OSPF,
  IS-IS and BGP neighbours
- scheduled tasks: download IP lists or run commands on a cron schedule
- virtual firewalls, each with its own routing, rules, DHCP and DNS, with optional
  internal links between them
- IP prefixes and addresses in a hierarchical tree (IPAM)
- troubleshooting from the GUI: logged packets, DNS query log, connection table
  (conntrack), routing tables, ARP/ND and LLDP neighbours, packet capture viewed with
  Wireshark (Wiregasm) in the browser, traceroute (mtr), and a console on the firewall
- users and roles: global admins and viewers, and per-virtual-firewall admins
  (multitenancy), each virtual firewall's daemons sandboxed apart
- firewall clusters: two firewalls, active and standby, with the same addresses and a
  witness's vote; DHCP leases and connections copied to the standby, the configuration
  to the secondary, which can be promoted
- encrypted backups, deployment history with revert, and Debian and Portitor updates
  from the GUI

Every firewall keeps its own configuration: portitor-config, on the firewall, serves
its GUI and keeps the configuration, and a small root daemon next to it, the agent,
makes the changes. An optional portitor-manager manages several firewalls and firewall
clusters from another host. The [installer ISO](docs/install.md) sets up a standalone
firewall, a managed one, portitor-manager, or the two firewalls of a
[firewall cluster](docs/cluster.md).

## How it fits together

```
 browser ──► portitor-manager (its own login and configuration)      optional, on another host
                  │  HTTPS, pinned certificate; then each firewall's own login
                  ▼
 browser ──► portitor-config (Vue GUI + REST API, files)           runs on the firewall
                  │  HTTPS on 127.0.0.1, bearer token, pinned certificate
                  ▼
             portitor-agent (root daemon)                         runs on the firewall
                  ├─ nftables       one ruleset per virtual firewall
                  ├─ ip / netns     interfaces, VLANs, bridges, routes, veth links
                  ├─ WireGuard      wg syncconf
                  ├─ DHCP clients   in-process DHCPv4 and DHCPv6 (prefix delegation), for the WAN
                  ├─ DNS update     in-process RFC 2136 updates (ifnsupdate), provider APIs (libdns)
                  ├─ ACME           Let's Encrypt certificates (lego), HTTP-01 in the virtual firewall, DNS-01;
                  │                 the ACME proxy for internal hosts (an RFC 8555 server)
                  ├─ IP lists       downloads (CrowdSec LAPI, plain text) into nftables sets
                  ├─ scheduler      cron-style tasks
                  ├─ diagnostics    packet log (NFLOG), DNS query log, conntrack, capture, mtr, LLDP
                  ├─ dnsmgr2, BIND  DNS zones, per virtual firewall
                  ├─ dhcpd          DHCPv4, DHCPv6 and router advertisements, per virtual firewall
                  └─ FRR            BGP, OSPF, VRRP and BFD, per virtual firewall that uses them
```

- **portitor-config** holds the firewall's configuration in files (a YANG tree). On
  *Deploy* it builds a complete desired-state document (`internal/fwconfig`) and sends
  it to the agent (and to its cluster secondary's). It runs as an unprivileged user; the
  agent re-checks everything it is sent.
- **portitor-agent** validates the document again, renders every config file
  (`internal/render`) and makes the system match. It never reads portitor-config's files.
- **portitor-manager** (optional) has its own users and a small configuration of its
  own (the firewalls, firewall clusters and witness strings, in `portal.json`). It
  adds firewalls and clusters over SSH, and passes each firewall's GUI through at
  `/fw/<name>/`, where the firewall's own login and roles apply as well. It holds no
  firewall configuration and no agent tokens.
- **Virtual firewalls** are separate firewalls on one host. The default virtual firewall is the host itself; every
  other virtual firewall is a Linux network namespace (`fw-<name>`) with its own interfaces,
  routing table, nftables ruleset, BIND and DHCP server. **Links** are veth pairs between
  virtual firewalls. The default virtual firewall is not listed on the *Virtual firewalls*
  page and can't be changed or deleted. Its files are where a sysadmin expects them, run by
  the distribution's own units: `/etc/nftables.d/portitor.nft`, `/etc/wireguard/<if>.conf`,
  `/etc/bind/named.conf` (`named`); a file it
  replaces is kept as `<file>.portitor-orig`. Every other virtual firewall's are under
  `/etc/portitor/instances/<name>`, run by `portitor-*@<name>` units. Every virtual
  firewall's DHCP server, the default one's too, is Portitor's own
  (`portitor-dhcpd@<name>`, as an unprivileged user, config in
  `/etc/portitor/dhcpd/<name>`), and sends the router advertisements too.
- **Interfaces** carry their own addresses, IPv4 and IPv6 mixed, as many as needed,
  each with its prefix length (`192.168.1.1/24`, `fd00:1::1/64`). An IPv6 address can be
  relative to the prefix a WAN interface gets delegated (`<wan0>:1::1/64`); the agent
  fills in the prefix, and applies again when it changes.
- **IP addresses** live in a prefix tree per virtual firewall. Nesting follows from CIDR
  containment; the interfaces' addresses and their prefixes appear in it by
  themselves. A prefix with DHCP on becomes a DHCP scope (DHCPv4 or DHCPv6) on the
  interface with an address in it; several scopes on one interface are served
  together, so clients get addresses from all of them. An IPv6 prefix can send router
  advertisements, optionally with SLAAC; DHCPv6 needs them. An address with
  a DNS name gets an A/AAAA record (PTR generated), and with a MAC also a fixed lease.
- **IP lists** are address lists the agent downloads: the ban decisions of a CrowdSec
  Local API (as a bouncer, with its API key), or plain text with one address or prefix
  per line (a CrowdSec blocklist integration with HTTP basic auth, Spamhaus DROP, ...).
  A rule uses one as `@name` in its source or destination; it becomes a pair of
  nftables sets (`name_v4`, `name_v6`) in every virtual firewall whose rules use it, loaded in
  the same transaction as the rules. The agent downloads a list when it is first
  deployed and whenever a scheduled task says so, from the firewall host (root
  namespace); a failed download keeps the last good one, which also survives a restart.
  A download that is not a list (an HTML error page, JSON that is not a decision
  stream) counts as failed. A list is *ok* once its sets are loaded. See [docs/crowdsec.md](docs/crowdsec.md) for blocking with CrowdSec.
- **Scheduled tasks** run on the firewall on a cron schedule, in its time zone: download
  an IP list again, or run a shell command as `console_user` (off when the console is).
- **Hosts & prefixes** are named addresses. A name can be used wherever addresses are
  entered (rules, NAT, routes, DNS, DHCP, WireGuard); portitor-config expands it when it
  builds the document. A host may have an IPv4 and an IPv6 address: a rule with
  addresses of both versions is rendered as one nftables rule per version, and a
  port forward to such a host as one DNAT per version.

## Safety

- **Commit-confirm.** After *Apply*, the agent rolls back to the previous
  configuration unless the change is confirmed within the timeout (default 120 s).
  If a rule cuts off the GUI, waiting is enough. The rollback target is on disk
  before anything changes, so an unconfirmed change is also rolled back if the agent
  restarts or crashes; a rollback that fails is tried again every minute and at the
  next start. The first apply has nothing to roll back to, and a timeout of 0 turns
  confirmation off.
- **Anti-lockout.** The agent always accepts its API port, SSH (22) and
  portitor-config's port (8444, `config_port`) from `allow_from`, whatever rules
  are deployed.
- **Closed at boot.** Before any interface is configured, `portitor-early.service`
  loads a minimal policy (`table inet portitor_early`): nothing is forwarded, and
  the host takes only loopback, established traffic, essential ICMP, DHCP replies
  and the anti-lockout rule. The agent removes it once it has loaded the host's
  ruleset. If the agent can't apply (or there is no configuration yet), the host
  stays closed: with `anti_lockout: false` or no `allow_from` beyond loopback (the
  installer's default for a firewall that is not in a cluster), only the console reaches
  it then, where `nft delete table inet portitor_early` opens it again.
- **Atomic rulesets.** Each ruleset is checked with `nft -c` before anything changes,
  and loaded as a single transaction, before the virtual firewall's interfaces come up or
  forwarding is turned on. A failed apply restores the previous configuration; if
  that fails too, the deployment says so.
- **Default deny.** All chains (input, forward, output) drop unless a rule accepts; new
  virtual firewalls start with an "allow all output" rule. Established/related traffic, ICMP
  errors, IPv6 neighbour discovery and the services you enable (DHCP, DNS, WireGuard
  ports, the WAN DHCP client) are accepted before the rules. Port forwards are
  accepted after the forward rules, so a rule can drop what a port forward would let
  in (an IP list, say). A new drop rule does not end connections that are already
  established.
- **Agent API.** TLS 1.3 only, bearer token (constant-time compare), client address
  allowlist. portitor-config pins the agent's self-signed certificate by SHA-256
  fingerprint, and the portal pins each portitor-config's certificate the same way.
- **Untrusted input.** Every name, address and comment is validated on both sides
  before it reaches an nftables, BIND, DHCP or WireGuard file.
- **GUI.** bcrypt passwords, login rate limiting, HttpOnly SameSite=Strict session
  cookie, JSON-only mutating requests (CSRF), strict CSP. Private keys and TSIG
  secrets are never sent to the browser, except a generated WireGuard client config.
- **Console.** *Console* in the menu (or its own window, from the top bar) is a
  shell on the firewall that the agent runs as `console_user` in `agent.yaml`
  (default `portitor`; `none` turns it off). The shell has that user's rights,
  which on a host set up by `install.py` include sudo. portitor-config allows the
  WebSocket from its own origin only, and logs who opened it. An open console closes
  when its session expires or is revoked (password changed, user deleted). Command
  tasks run as the same user, and `none` turns them off too.

## Install

**Single box, from the ISO.** The installer ISO (amd64) installs Debian 13 with
everything on it, the GUI included. At the first boot it asks for the LAN interface,
its address and a password, then you continue in the GUI. See
[docs/install.md](docs/install.md) and [docs/updates.md](docs/updates.md); building
the ISO (`iso/build.sh`) is in [DEV.md](DEV.md).

**With install.py.** `install.py` installs and updates from a GitHub release (SHA-256
verified): portitor-agent and portitor-config on the firewall, and portitor-manager
where you want it, on this host or over SSH as `portitor` (`--ssh-user`; a user
with passwordless sudo, or root). If it cannot log in, it prints how to create that
user and its sudoers entry. Download it from a release, then:

```sh
./install.py --agent 192.168.1.1            # first install of a firewall: binaries, units, example configs
./install.py --manager --agent 192.168.1.1  # ... and portitor-manager here, managing it
./install.py                                # later: pick a release; updates what is installed
./install.py --install latest --yes         # unattended update
```

On an update it restarts the agent first (it rejects document fields it does not know,
so it must not be older than portitor-config), then stops portitor-config, checks its
data directory and starts it again, then portitor-manager. An installation older than 1.0.0
is refused: update it to 1.0.0 first. From portitor-manager's host it finds the
firewalls in its configuration (`portitor-manager list-firewalls`) and their cluster peers (or `--agent HOST,HOST...`), and updates them
one at a time, a cluster's secondary first, waiting until each hears its peer again, so
one firewall of the cluster keeps forwarding. A
systemd unit you changed is shown as a diff and kept unless you confirm. `--dry-run`
shows what would change; `--source` builds and installs a source checkout instead.

A first install creates the configs but starts nothing, and prints what is left to do.
By hand, it is:

On the **firewall** (Debian/Ubuntu shown; needs nftables, iproute2, wireguard-tools,
bind9, bind9-utils; frr and frr-pythontools for BGP, OSPF, IS-IS, VRRP and BFD; tcpdump,
tshark and mtr-tiny for packet capture and traceroute):

```sh
make install-agent                          # binary, systemd units, /etc/portitor/agent.yaml
portitor-agent init --host 192.168.1.1      # prints token + certificate fingerprint
$EDITOR /etc/portitor/agent.yaml            # listen address, allow_from
useradd --system --no-create-home --shell /usr/sbin/nologin portitor-dhcp   # the DHCP servers' user
systemctl disable --now named frr   # the agent starts them when the default VF uses them
systemctl enable --now portitor-agent
```

Take the interfaces you hand to the firewall away from NetworkManager, systemd-networkd
or netplan; the agent manages their addresses and routes. This matters most for a WAN
interface in DHCP mode: with a second DHCP client on the same MAC address the ISP often
answers only that one, and the agent logs `unable to receive an offer` and names the
address the other client set. On Ubuntu the installer writes a netplan file with
`dhcp4: true` for the interface. From the console (the interface loses its address),
remove the interface from `/etc/netplan/*.yaml`, then:

```sh
netplan apply
ip addr flush dev ens18 scope global        # networkd may leave its address and route
ip route del default dev ens18 proto dhcp
```

Keep netplan entries for interfaces the firewall does not manage (a separate management
port, say).

An empty netplan config is not always enough. Check which file systemd-networkd uses:

```sh
networkctl status ens18        # "Network File:"; "unmanaged" is what you want
```

On Ubuntu releases whose initramfs is built by dracut, `Network File:` can be
`/run/systemd/network/zzzz-dracut-default.network`: dracut's catch-all, with DHCP
(IPv4 and IPv6) on every interface, written at every boot. Besides the DHCP lease it
takes the DHCPv6 client port, so the agent's DHCPv6 client reports `bind: address
already in use (systemd-network holds the DHCPv6 client port 546 ...)`. Mark the
firewall's interfaces unmanaged in a file that sorts before it (networkd uses the
first matching file):

```sh
cat >/etc/systemd/network/10-portitor-unmanaged.network <<'EOF'
# The Portitor agent configures these interfaces.
[Match]
Name=ens18 ens19

[Link]
Unmanaged=yes
EOF
networkctl reload
ip addr flush dev ens18 scope global
ip route del default dev ens18 proto dhcp
```

List every interface the firewall manages under `Name=` (space separated; globs such
as `ens*` work), and leave out a management port that networkd should keep.
The installer ISO does not need this: it is Debian with ifupdown, and neither
netplan nor dracut is installed.

When portitor-config reaches the agent, it adds the firewall's physical interfaces it
has not seen before to the default virtual firewall, as they are configured at that moment
(link state and static addresses), so a first deploy leaves them as they are. An
interface you delete is not added again. Physical interfaces in the configuration
that the firewall does not have are shown as a warning.

Then, also on the firewall, portitor-config, with a system user `portitor`:

```sh
make install-web                            # embedded frontend; portitor-config is a symlink
cp deploy/config.yaml /etc/portitor/config.yaml && $EDITOR /etc/portitor/config.yaml   # jwt_secret, tls_cert
install -d -o portitor -g portitor -m 0700 /var/lib/portitor-config
sudo -u portitor portitor-config migrate
sudo portitor createadmin admin
cat /etc/portitor/agent.token | sudo -u portitor portitor-config set-agent --token-file - --fingerprint <agent fingerprint>
systemctl enable --now portitor-config
```

Day to day, every command for people is `sudo portitor ...` (`sudo portitor --help`):
the agent's state and actions, and the configuration, users and cluster, which it hands
to portitor-config run as the service user `portitor`, so the files written in its data
directory stay writable for the service. `portitor-config` and `portitor-agent`
themselves are for the services and the installer. Its session cookie needs HTTPS: set
`tls_cert` and `tls_key` in `config.yaml` (install.py makes a self-signed one), or put a
TLS reverse proxy in front.

Then open the GUI (`https://<firewall>:8444`), configure the default virtual firewall
`main` (created on first start), and deploy. With portitor-manager, add the firewall
there (*Add firewall*; see [docs/portitor-manager.md](docs/portitor-manager.md)).
[docs/gui.md](docs/gui.md) describes the GUI, and [docs/rules.md](docs/rules.md) is a
guide to writing firewall rules, port forwards and hairpin NAT. The Help page in the GUI
has every guide.

## Not yet supported

PPPoE, and a boot-time ruleset in place before the agent starts.

See [DEV.md](DEV.md) for development and [AGENTS.md](AGENTS.md) for the code layout.

## Licence

Copyright 2026 The Portitor contributors.

Portitor is free software: you can redistribute it and/or modify it under the terms of
the GNU Affero General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version. See
[LICENSE](LICENSE). If you run a modified Portitor that others use over a network, the
AGPL requires you to offer them its source.

portitor-manager (the binary portitor-config runs from) includes Wiregasm (Wireshark compiled to WebAssembly, the packet capture
viewer), licensed under the GNU GPL version 2 or later; its licence and source are at
`/wiregasm/LICENSE` and `/wiregasm/SOURCE` in the GUI.

Contributions are accepted under a Developer Certificate of Origin (`git commit -s`),
not a CLA; see [CONTRIBUTING.md](CONTRIBUTING.md).
