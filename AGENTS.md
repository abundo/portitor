<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# AGENTS.md

Architecture and conventions for agents working in this repository. Setup, build
and test commands are in [DEV.md](DEV.md); the product overview and security model
are in [README.md](README.md).

## Design before features

A feature must fit the architecture: in the layer that owns it, through the
existing seams (the tree, confcheck, the builder, render, the agent), keeping the
invariants below. If it can't be added that way without a workaround (a special
case in a layer that shouldn't know about it, duplicated logic, state kept beside
the tree), don't build the workaround. Stop, before writing code or as soon as it
shows up, and tell the maintainer: what doesn't fit and why, the refactor you'd
recommend and its rough size, and any smaller part of the feature that fits
cleanly now. Go on only once they've chosen.

## Layout

| Path | What |
|---|---|
| `cmd/portitor-manager` | One binary, two programs by name: `portitor-manager` is the portal (`portal.go`: `start`, `witness`, `check`, `createadmin`, `add-firewall`, `add-witness`); run as `portitor-config` (a symlink, `main.go`) the firewall's configuration, GUI and API: `start`, `migrate`, `createadmin`, `set-agent`, `agent-url`, `bootstrap` (ISO first boot), `fingerprint`, `portal-info`, `secondary-info`, `add-secondary`, `witness-string`, `promote`, `import-vf` and the console commands (`console.go`, `cli` among them) |
| `cmd/portitor-agent` | Agent daemon on the firewall: `start`, `init`, `render`, `netns-exec`, `early` (the boot-time policy); run as `portitor` (a symlink, `cli.go`) it is a CLI over the agent's root-only socket `<run_dir>/agent.sock`: `show ...` over the GET routes, and actions that change no configuration (`request agent confirm`, `request agent rollback`, `request dhcp renew`, `request iplist update`, `request blocklist update`, `request ids ruleset update`, `clear connections`) over the POST routes in `localWrites`; and the one command for people: portitor-config's commands for people (`configCommands` in `cliconfig.go`: `cli`, `set`, `commit`, `confirm`, `rollback`, `createadmin`, `promote`, ...) it runs by exec with `PORTITOR_VIA`, so their help names `portitor`; `setup` runs the ISO's `portitor-setup` (`addSetupCommand`, only where that is installed); `install` runs install.py's kept copy `agent.InstallerPath` with python3 and its own options (`addInstallCommand`, only where that copy is); portitor-config run by them as root runs itself again as its data directory's owner (`runAsOwner`), and refuses them to a person at a terminal who types them as `portitor-config` (`moved.go`; scripts and portitor-manager's SSH calls still run them) |
| `internal/fwconfig` | The desired-state document and `Validate()`. **The contract between web and agent.** |
| `yang` | The YANG modules: the configuration's schema (module `portitor`, a submodule per area, the state in `portitor-state`, `portitor-extensions`), embedded by `yang.go`; edited by hand |
| `internal/schema` | The modules compiled (goyang) into the tree every frontend walks: kinds, keys, order, types and their checks, defaults, descriptions, `px:` extensions, the lists' actions (`Action`: kind `px:action`, typed input and output) |
| `internal/datastore` | The configuration as a tree of the schema: set, delete, rename (rewriting leafrefs), move, validate, RFC 7951 JSON, diff and patch, the CLI's text and flat forms; `Store`, the shared candidate with its rebase and commit |
| `internal/datastore/sqlmap` | The tree as rows, by the modules' `px:` extensions (`Rows`; `Adder` makes entries from rows, for the imports); the entries' ids kept by path (`IDs`, the pure `PlanIDs`; stored by `records` in `entry-ids.json`) |
| `internal/records` | What portitor-config keeps besides the configuration tree, as one interface (`Store`: history, counters, firewalls, users and TOTP, the directory, roles, the ids the tree mapping needs; `FollowChange` is the one transaction a candidate change takes): `Files` (`store.go`) implements what is kept in files (`Kept`): the entries' ids (`entry-ids.json`), the commit counter and web certificate (`state.json`), the deployment log (`deployments.jsonl`, pruned by Settings' `keep-deployments` and `keep-deployment-days`), the known interfaces (`known-nics.json`) and the users' runtime values and firewalls' generations (`sessions.json`) (`files.go`, `deploylog.go`, `sessions.go`; a backup carries the ids, the replica's copy all of them, a copy's ids never lowering the highest given here); web's `treeRecords` answers the users, roles, directory and firewalls from the tree on top of it; `web`, the builder and `confview` use it (`Server.rec`); contract tests in `records_test.go` |
| `internal/confview` | The candidate (or any tree) as rows decoded into the `models` structs, a slice per list, with their ids (`View`, `Load`, `RowOf`): what the builder and portitor-config's code of before the tree read; no tables behind it |
| `internal/netconf` | NETCONF (RFC 6241/6242) on the datastore, the SSH server's `netconf` subsystem: framing (1.0 and chunked), XML, `edit-config` with every operation, subtree filters, `commit` with `confirmed-commit`, locks (`Store.Lock`), `get-schema`, the modules' actions (RFC 7950 `<action>`, `action.go`, through `Env.Action`) |
| `internal/snmp` | SNMP for the state, read-only: `agentx` the subagent side of AgentX (RFC 2741: open, register, get, getnext, getbulk; a `Master` for tests), `mib` the YANG state as SNMP objects (a list a table indexed by its and its parents' keys, the top-level state container scalars) under a base OID, the numbers in `oids.json` (never reused; `go test ./internal/snmp/mib -update` numbers new state nodes and writes `deploy/mib/PORTITOR-MIB.txt`), the MIB text and a snapshot for answers |
| `internal/cli` | The CLI (SR Linux style): commands, path parsing, `?` help and Tab completion from the schema, the terminal (x/term), scripts, and the SSH server; `tools` runs the actions (`tools.go`, SR Linux style) |
| `internal/render` | Pure functions: document → nftables, WireGuard, named.conf, the DHCP server's dhcpd.json (`dhcpd.go`), chrony.conf (`chrony.go`), snmpd.conf (`snmpd.go`), rsyslog.conf (`rsyslog.go`), openvpn.conf (`openvpn.go`), dnsmgr2 config, FRR (`frr.go`: frr.conf with BGP, OSPF, IS-IS, VRRP and BFD, daemons, vtysh.conf) |
| `internal/agent` | Agent: apply/reconcile, commit-confirm, DHCP and DHCPv6 (prefix delegation) clients (woken when their interface gets a carrier, `linkwatch.go`), IP lists, task scheduler, packet log (NFLOG), DNS query log (BIND logs to the journal, followed with `journalctl`, filtered by the agent, `querylog.go`), WireGuard endpoint re-resolving, packet capture (tcpdump, streamed rate-limited), connectivity tests (ICMP echo on a raw socket, TCP connect, UDP datagram, DNS query (miekg/dns), HTTP/HTTPS GET (dialed to the resolved address, the typed name as Host and SNI), ARP request on a packet socket, from the agent's own sockets opened in the instance netns by `withNetns`, streamed as JSON lines, `probe.go`, `probe_app.go`), traceroute (`mtr --raw`, streamed as JSON lines, `trace.go`), iperf3 tests (client or server, `--json-stream` read into JSON lines, a server's port in the ruleset's timeout set `render.IperfServerSet` while it runs, `iperf.go`), service logs (`journalctl --follow` of a status service unit, streamed as text, `servicelog.go`), the host's whole journal (`POST /v1/journal`) and rsyslog's state (`GET /v1/syslog`, `syslog.go`), LLDP (sent and heard on raw sockets, `lldp.go`), neighbours (ARP/ND, LLDP), NAT64 (a Jool instance per namespace; its sessions and counters for `GET /v1/nat64`, `nat64.go`), traffic shaping (CAKE, IFB devices for receiving, HTB classes for the rate limits that shape (`fwconfig.Instance.Shapers`) by packet mark `render.ShaperMark`; planned from `tc -j` output, `shaping.go`; their traffic and the policers' drop counters `render.RateLimitDropCounter`, `ratelimits.go`), BGP, OSPF, IS-IS, VRRP and BFD state (FRR's JSON through `vtysh`, `bgp.go`, `ospf.go`, `isis.go`, `vrrp.go`, `bfd.go`), VRRP's macvlan devices (`vrrp.go`), 6in4 tunnels' endpoint updates at Hurricane Electric's tunnel broker (from the instance netns, on address changes, `tunnelbroker.go`), VXLANs' learning, EVPN bridge port flags and static flood lists (`vxlan.go`), OpenVPN's logins through its management socket, checked as portitor-config checks a login, against the document's users and `Directory` (`openvpn.go`), the VRFs' source rules and sysctls for the firewall's services (`vrf.go`), status (the host's memory, CPU times, load and disk use from /proc and statfs, `host.go`), API server |
| `internal/dhcpd` | The DHCPv4 and DHCPv6 server and the IPv6 router advertisements, `portitor-agent dhcpd <instance>` (`portitor-dhcpd@.service`, every instance's, as the user `portitor-dhcp`): the DHCPv4 wire format read tolerantly and written as clients expect (`packet4.go`), the handlers as pure functions over the store and a clock (`v4.go`, `v6.go`), the append-only lease log (`store.go`), the ARP check before an offer (`probe.go`), sockets per interface, reload and the control socket (`run.go`), the replication to an HA standby (`repl.go`), and the router advertisements (`ra.go`: the message, the timing and the deprecation of a removed prefix as pure functions; `rarun.go`: a raw ICMPv6 socket and goroutine per interface) |
| `internal/dyndns` | DNS update client ("DNS update" in the GUI): RFC 2136 (from ifnsupdate), sent from the instance netns, or a DNS hosting provider's API through libdns (`providers.go`, matching `fwconfig.DNSProviders`), called from the host |
| `internal/acme` | ACME certificates through lego: accounts, orders, the stored chain and key (`<state_dir>/certificates/`); the agent's `acme.go` schedules them and answers HTTP-01 in the instance netns, opening port 80 by the `acme_http` set (`render.ACMEHTTPSet`), or DNS-01 (`dns01.go`: the TXT record at `_acme-challenge.<domain>` after its CNAMEs, lego's `EffectiveFQDN`) through a DNS update client's provider (`dyndns.TXTUpdater`, copied into the certificate as `fwconfig.DNS01` by the builder) |
| `internal/acmeserver` | ACME server (RFC 8555 subset: accounts, orders, HTTP-01, finalize), with the policy, validation and issuing left to `Hooks`; used by the agent's ACME proxy (`acmeproxy.go`) |
| `internal/nftimport` | nftables file (`nft -j list ruleset`, read by the agent's `POST /v1/nftables/parse` in a new network namespace, `nftparse.go`) → rules, NAT rules, hosts/prefixes, services, and what it leaves out, with jumped-to chains inlined in groups; written by `web/nftimport.go` into the candidate (`userEdit`, each entry through `addChecked`), a preview being the same edit thrown away |
| `internal/iplist` | Downloads IP lists (CrowdSec LAPI decisions, plain-text lists with ranges and JSON lines, and countries' RIR delegations from `CountrySources`: ipverse, then ipdeny); the public blocklists the GUI offers are `web/frontend/src/utils/ipListFeeds.js`, the countries `utils/countries.js` |
| `internal/idsrules` | Downloads the IDS ruleset (`fwconfig.IDSRuleset`: a .tar.gz of .rules files, Emerging Threats' layout, or one .rules file; conditional requests through `dnsblocklist.Download`) and writes Suricata's rules, classification and reference files, each replaced by a rename |
| `internal/dnsblocklist` | Downloads DNS blocklists (RPZ zone files, domain lists, hosts files, zipped or not; conditional requests) and writes their names, checked, as RPZ records; the public lists the GUI offers are `web/frontend/src/utils/dnsBlocklistFeeds.js` |
| `internal/ldapauth` | LDAP/Active Directory search-and-bind login, test and tree browsing (from factum2), shared by portitor-config's logins (`web/directory.go`) and the agent's OpenVPN logins |
| `internal/oui` | MAC address → vendor: Wireshark's manuf file (`DefaultURL`) parsed, gzipped or not, and looked up by the longest prefix (/24, /28, /36); the agent's `macvendors.go` downloads it by a task of kind `mac-vendors` (`fwconfig.TaskMACVendors`; on apply when such a task exists and it never was), keeps it in `<state_dir>/mac-vendors`, and adds `vendor` to the neighbours, LLDP neighbours, DHCP server leases and NICs it answers |
| `internal/wgkeys` | WireGuard key generation (wg(8) base64) |
| `internal/wgimport` | wg-quick config file → the interface's keys, port, addresses and MTU, and its peers (`Parse`, pure); written by `web/wgimport.go` |
| `internal/buildinfo` | Version, commit and date, set at link time (Makefile `LDFLAGS`, `.goreleaser.yaml`) |
| `internal/totp` | TOTP codes (RFC 6238), shared by portitor-config's two-factor login and the agent's OpenVPN logins |
| `internal/events` | The Notification Center's model (design `dev/design-notifications.md`): the kinds of events (`Kinds`, append only, their default severity and alarm mode, overridden by `fwconfig.Document.Events`), their journal entries (`SYSLOG_IDENTIFIER=portitor-event`, `PORTITOR_*` fields, written by journald's native protocol, read by `journalctl -o json`, the cursor the event's id), and the open alarms (`Alarms.Apply`, pure; `Store`, `<state_dir>/alarms.json`); the agent's `events.go` serves `/v1/events` and `/v1/alarms` |
| `internal/notify` | Sending the Notification Center's events to people (phase 2): rules, messages, email (SMTP), batching and retries; fed by `web/notify.go` |
| `internal/cron` | crontab(5) schedule parser for tasks (shared by web and agent) |
| `internal/agentapi` | Agent API wire types (shared by agent and client) |
| `internal/agentclient` | portitor-config's HTTPS client for the agent, with certificate pinning (`PinnedTLS`, which the portal and the replica use too) |
| `internal/builder` | Database → `fwconfig.Document` (resolves ids, IPAM, DHCP scopes, DNS names) |
| `internal/ipam` | Prefix tree by CIDR containment, next free address |
| `internal/netobj` | Named hosts/prefixes (`address_objects`) and address lists (`address_lists`): name checks and expansion |
| `models` | The configuration's rows (their `gorm:"column:..."` tags name the columns, read by `confview/fields.go`; no GORM) and the deployments |
| `web` | Echo v5 server (`server.go`: routes): auth, the configuration API (`configapi.go`: `/api/schema`, `/api/config`, `checkEdit`; the YANG actions' handlers and the GUI's own file actions `configactions.go`), the configuration as rows (`confview.go`: `view`, cached per candidate, `userEdit`, `editConfig`, `rowWriter`), the firewalls (`firewalls.go`, a `treeResource`), the handlers' errors (`errors.go`), commits (`commit.go`), other handlers (`handlers.go`), the commits' configurations (`revert.go`), tenancy (`tenancy.go`), roles (`roles.go`, `access.go`), agent proxies (`console.go`, `capture.go`, `probe.go`, `trace.go`, `iperf.go`, `servicelog.go`, `syslog.go`, `connections.go`), WireGuard config import (`wgimport.go`), backup/restore (`backup.go`, `snapshot.go`: the configuration's files, `copybundle.go`), `config.yaml` (`config.go`), the HA replica and promotion (`replica.go`, `promote.go`), the witness (`witness.go`, `portalwitness.go`), and portitor-manager, the portal (`portal.go`, `portalapi.go`, `portalstore.go`, `portalssh.go`, `portalpair.go`; its GUI is `web/frontend`'s `portal.html`, `src/portal/`) |
| `web/frontend` | Vue SPA; `CrudPage.vue` drives most pages from field/column schemas, on a YANG list (`api/config.js`: `treeApi`, `vfApi`) |
| `docs` | User guides, by task first (install, first-firewall, vpn, backup, updates, troubleshooting, cluster, cluster-runbook, portitor-manager, gui), then by feature; every `docs/*.md` is bundled into the GUI's Help page as a book (`src/docs.js`: its parts are `TOPICS`, the chapters numbered in that order; `utils/helpbook.js` renders them: numbered headings, an image alone in its paragraph a numbered figure (its alt text the caption) opening in `FigureViewer`, GitHub's `> [!NOTE]` callouts, the search; `/help/book` the whole book, for print), and links between them stay in the GUI. A release publishes the same book online, GitHub Pages from the branch `gh-pages`, a folder per minor release, and its PDF (`book.html`, `src/book/`, `dev/book.sh`, `dev/book-publish.py`; DEV.md). Diagrams are D2 (`docs/*.d2`), rendered by `make docs-diagrams` into committed SVGs (one without its own theme also as `<name>-dark.svg`, shown in dark mode), checked by `make lint`. No implementation details: those are `dev/` (the guides replaced at 1.1.0 are `dev/arch-*-guide.md`, `dev/arch-moved-from-docs.md`) |
| `deploy` | systemd units and example configs |
| `dev` | Dev configs and `seed.sh`; design docs (`design-*.md`) and code maps moved out of this file (`arch-*.md`; `arch-files.md`: the data directory's files, locks, numbers, crash recovery, migrations and rollback); `dev/lab` runs a real apply in two podman containers |
| `install.py` | Installs/updates a firewall (agent and portitor-config) and portitor-manager (the portal) from a GitHub release (`.goreleaser.yaml`), `--source` or `--local`; refuses, before replacing anything, an installation older than 1.0.0 (`check_upgrade_path`, `MIN_UPGRADE_FROM`) or a data directory without `layout.json` (`check_data_dirs`), or one the release's `portitor-config migrate` can't read, run on a copy (`check_config_reads`), or an installation older than the release says it updates from (`portitor-manager upgrade-info`: `buildinfo.MinUpgradeFrom` and the data layout; `MIN_UPGRADE_FROM` only for a release without it); its logic is tested by `dev/test_install.py` (`make test`, stdlib only) and type-checked by mypy (`make lint`); keeps each host's installed release (binaries, units, `/etc/portitor`, the updated services' data directories, copied stopped) in `/var/lib/portitor-previous/previous` (`take_previous`) and puts it back when a step or a health check after the restarts fails (`restore_previous`, `service_healthy`, `agent_answers`), stopping the update there; the agent runs its copy in `/usr/lib/portitor` for GUI updates |
| `iso` | Installer ISO: Debian netinst + preseed + an apt repository of `packages.txt` and its dependencies, so the installation needs no network (`build.sh`, `target.sh`), setup (`portitor-setup.py`, installed as `portitor-setup`: runs `portitor-config bootstrap` at first boot, `--reconfigure` when run again; role `both` the firewall with its GUI (agent and portitor-config), role `agent` the same firewall, ending with a portal string for portitor-manager, role `web` portitor-manager alone (its first user made with the console password, `portitor-manager createadmin`), which adds a firewall with `--join` (`portitor-manager add-firewall`); roles `primary` and `secondary` an HA pair: the secondary only its HA link and management, ending with a secondary string (its agent's token) that the primary's `--join` adds and commits), QEMU test VM (`vm.sh`; `VM_NICS` and `VM_QMP` for a cluster's segments and cable cuts, `qmp.py`), end-to-end tests (`test.sh`: with the gate test on the shipped kernel, `dev/lab/gate-test.py --ship`, and a backup restored on a fresh install; `test-split.sh`, `test-update.sh`, `test-ha.sh`: a firewall cluster with its witness through NIC changes, agent stops, cable cuts and a promotion; `make iso-e2e`, `iso-e2e-ha`) |

## Terms

An *instance* (code, API) is a **virtual firewall** (short **VF**) in the GUI,
docs and user-facing messages. An *HA pair* (code: `ha*`, `fwconfig.HA`, the agent's
`/v1/ha` and `/ha/v2` routes) is a **firewall cluster** in the GUI, docs, messages and
the configuration's names (`cluster-*` leaves, `system cluster`); its *HA link* is the
**cluster link**, and *open/closed* (the gate) is **active/standby** (or fenced) to the
user. *The portal* is **portitor-manager** (until 1.1.0 named portitor-web; the code
keeps `portal*`). User docs (`docs/`) hold no implementation details: no file paths
inside the program, units, function or set names; those go in `dev/`.

## How it fits together

- **Processes.** On every firewall, portitor-config (portitor-manager run under that
  name, `Config.Local`, `/etc/portitor/config.yaml`) owns the data directory
  (`Config.Dir()`, the directory of `db.path`; files only, no database), the
  GUI and the API, as the service user; the agent runs as root and owns the system.
  They talk over the agent's HTTPS API (`internal/agent/server.go`, `/v1/...`; wire
  types in `agentapi`): a bearer token (`token_file` in `agent.yaml`) and a pinned
  certificate fingerprint (`agentclient.New`), usually on 127.0.0.1 (why the
  split, and why portitor-config stays on the firewall:
  [dev/design-agent-config-split.md](dev/design-agent-config-split.md)). On the
  firewall, the root-only socket `<run_dir>/agent.sock` serves the GET routes and
  `localWrites` without the token (`localHandler`), for the `portitor` CLI.
- **portitor-manager, the portal** (`web/portal*.go`, `manager.yaml`, GUI `src/portal/`):
  optional and standalone, with its own YANG tree, users and GUI; it adds firewalls
  and HA pairs over SSH, proxies each at `/fw/<name>/` with its pinned certificate,
  and can be an HA pair's witness. The code map is in
  [dev/arch-portal.md](dev/arch-portal.md).
- **Firewalls** (the global list `system firewall` of the tree, `web/firewalls.go`, Admin → Firewalls; `firewallsResource`, a `treeResource` committed on write; each one's generation is runtime, `records.Generations`, in `sessions.json`; tasks' `firewall` leaves are leafrefs, so a rename follows; a backup keeps this installation's own, a replica's copy takes the primary's whole): the hosts
  portitor-config deploys to, each with its agent (URL, token, fingerprint) and its
  `generation`: its own firewall, and its HA secondary. The agent URL is the host's address on the network; a
  portitor-config reaches its own agent, the one with its agent's fingerprint, at
  its `agent_url` (`Server.agentURL`), so the replica's copy of the rows works too. A
  configuration is one firewall's and its HA secondary's (`prepareFirewall` refuses a
  second firewall of its own); its host, the default instance, is the configuration's
  top level (see Configuration tree), named `hostname` when the first firewall is
  made (`addDefaultInstanceTo`). Every virtual firewall runs on the configuration's
  firewall, the one that is no secondary: no leaf names it (confview sets every
  instance row's `firewall_id`, `instancesOn`). A
  link joins instances on one firewall (an end may be the host, by its `hostname`), a task runs on one (`tasks.firewall_id`), known NICs are per firewall,
  and IP lists go to all. A proxy for one instance asks its firewall's agent
  (`instanceAgent`); the live views (status, leases, neighbours, routes, routing
  protocols, counters) ask all of them and merge (`fromAll`; an unreachable one is
  left out when there are several; leases and neighbours only an HA pair's active
  host's, `fromActive`); the logs and Updates are one firewall's
  (`?firewall_id=`, the first by default), picked in the GUI.
- **Deploy ("commit" in the GUI)**: `web/commit.go` `deploy` (phases `prepareCommit`, `checkAgents`, `reserveNumbers`, `applyTargets`, `settleTargets`, `recordDeployments` over a `commitPlan`; confirm and rollback `finishPending`) takes a snapshot of
  the candidate (`web/revert.go`) numbered by the commit counter (`records` `Own`, `state.json`), `buildDoc`
  runs `builder.BuildFirewall` on it for each firewall (merged into the
  firewall's live document for an instance admin), and each firewall whose
  document changed (all of them when none did) gets `POST /v1/apply` with a
  confirm timeout, and a `deployments` row with the commit's `commit_id` and the
  firewall's next generation. A commit to several firewalls always applies with a
  confirm window (`jointConfirm` without one) so that one failing rolls the others
  back, and confirms them all at once without a timeout. The agent validates, renders
  (`render.Render` → `Bundle`), preflights (programs installed, `nft -c` on
  every ruleset), then `applyLocked` (`internal/agent/apply.go`) creates
  namespaces, loads rulesets, moves and configures interfaces, writes files and
  reloads or restarts the units whose files changed (`applyServices`,
  `applyFRR`). The browser then confirms
  (`/v1/confirm`) or the agent rolls back on timeout. `POST /v1/render` is the
  preview, with the same code and no apply. Only one change can be pending at a
  time (`deployMu`, and the agent is asked).
- **HA pairs**: active/passive with the same addresses, the standby closed by the
  gate, a witness voting; the code map (files, functions, routes, timings) is in
  [dev/arch-ha.md](dev/arch-ha.md), the design in `dev/design-ha-cluster.md`, the
  user guides `docs/cluster.md` and `docs/cluster-runbook.md`.
- **HA replica and promotion** (`web/replica.go`, `web/promote.go`): portitor-config
  runs on both hosts of a pair. Its role is its agent's (`runRole`: the firewall row
  whose fingerprint is that of the agent at `agent_url`, asked for
  `GET /v1/ha/peer-config`): the secondary's (unless its configuration has it as the
  primary of the pair: promoted there, `primaryHere`), or a primary's taken over
  (stale), is a replica, which copies the primary's files (`GET /ha/v2/bundle`, the pair's
  secret, ETag its SHA-256; `takeSnapshot`) every 15 s and at once when the primary commits or, a second after, changes its candidate (`POST /ha/v2/notify`, `notifyReplica`, `candidateSaved` from the store's `Saved`), reporting each copy back (`POST /ha/v2/copied`, `web/replication.go`: the primary's `replication` compares its ETag with its own, a commit waits `replicaWait` for it and warns, never fails, and the *HA primary* badge says *not copied*), and
  refuses writes but `readOnlyAllowed` (`refuseOnReplica`); a pair whose agent has
  not answered yet is read-only too (`isReplica`). `POST /api/ha/promote` (or
  `portitor-config promote`) on a replica whose agent no longer hears the primary
  (else `force`) swaps the pair's rows (`promoteRows`: instances and tasks to it,
  `swapHAValues` for the links' addresses, `ha_primary_id`, secret and witness moved;
  the agent URLs stay), raises the epoch
  (`firewalls.ha_epoch`, on the secondary) and commits. The agent of a primary that
  hears a peer that is primary at a higher epoch is stale (`haManager.staleLocked`):
  closed, and refuses documents of an earlier epoch (`POST /v1/apply`),
  until it is caught up as the secondary.
- **Maintenance runs** (`web/maintenance.go`, Admin → Updates, Settings'
  `maintenance-*` leaves): the Debian upgrade, the newest bug fix release
  (`patchRelease`: same major and minor) and a reboot, on a cron schedule or by the
  firewall's `upgrade` action (`upgrade-status` the view), driven by portitor-config
  over the agents' update jobs (`/v1/system`), never by a replica. In a cluster one
  host at a time, the standby first; the active one hands over (`switchOver`) once
  the pair is `failover_ready`, and the host active before is made active again. Each
  host's phase is a step of `maintStep` (pure over `maintOps`, tested with a fake
  pair), kept in `records` (`maintenance.json`, not in copies) before a step it may
  not come back from, so a run goes on after its own host reboots or updates.
- **Bundles** (`web/bundle.go`): a virtual firewall as configuration, RFC 7951 JSON
  of the tree with its secrets: its entry, the shared objects (`bundleShared`,
  imported by name, reused when equal, a different one a conflict) and its links,
  each with the other instance by name (made on import once both are there). The
  firewall's DNS templates it uses are named (`Refs`) and must be there where it
  imports. Import gives the lists keyed by an id new ids,
  and folders those of the same kind, name and parent there. Left out: the
  instance's role (import makes one), OpenVPN's role, and what is the
  installation's (deployments, firewalls, known NICs, users). A new leaf or list
  needs nothing there. Global admins only: a bundle holds the instance's secrets
  (the instance's `bundle` action, `POST /api/instances/import`).
- **Console configuration** (`web/consolecli.go`, `cmd/portitor-manager/console.go`):
  `portitor-config` `api METHOD PATH [JSON]`, `set RESOURCE NAME
  KEY=VALUE...` (`--vf`, default the host), `commit [--confirm N]`, `confirm` and
  `rollback` run one API request in-process as the console admin
  (`ConsoleRequest`); the user rides in the request's context, which no network
  request carries, and every API check applies. Running them takes access to the
  data directory (root, or the service user).
- **Configuration tree and CLI** (`yang/`, `internal/schema`, `internal/datastore`,
  `internal/datastore/sqlmap`, `internal/cli`, `web/datastore.go`; design and phases
  in `dev/design-model-driven.md`, user guide `docs/cli.md`): the YANG modules are the
  configuration's schema; the CLI (SR Linux style) takes its commands, help and
  completion from it. Its sessions share a candidate (`datastore.Store`,
  `candidate.json` in the data directory): the configuration, which every write goes
  to; there are no configuration tables. Each change gives new entries their ids
  (`Store.OnChange`, `records` `FollowChange` with `sqlmap.PlanIDs`: by path in `entry-ids.json`, kept across a
  rename, never another entry's; a list keyed by `id` has its own). Code that reads
  the configuration as rows reads `confview` (`Server.view`: the candidate's rows,
  cached per candidate generation, `Store.CandidateGen`). A commit runs `deploy` on
  the candidate and keeps it as `deployed/<commit>-config.json`; running is the live
  commit's, the first candidate running. `portitor-config cli` is the console admin's;
  `ssh_listen` serves it over SSH to the GUI's users (`cliLogin`: `authenticateUser`,
  two-factor codes, the login limits), with their access by path (`treeAccess`), and
  NETCONF as its `netconf` subsystem (`internal/netconf`, sharing the candidate and
  the locks). The firewall's host (the default instance) is the tree's top level
  (since 1.1.0; `yang/portitor-system.yang` grouping `host`: `hostname` and the
  grouping `vf-config`), and the virtual firewalls are the `virtual-firewall` list
  (`datastore.VFList`; `instance` before 1.1.0), whose `dns-server` holds
  `vf-dns-templates` where the host's holds the firewall's. The tree is grouped by
  function (since 1.1.0; `dev/design-functional-tree.md`): `dns-resolver`,
  `dns-server`, `dhcp-server`, `ntp`, `snmp`, `log`, `firewall { rules rate-limit nat
  nat64 }`, `routing` (`vrf`, `static [vrf] route <prefix> next-hop|interface`, `bgp`
  with `vrf <name>` blocks inside, `ospf`, `ospf3`, `isis` likewise, `bfd`, `vrrp`,
  `policy-route`, the policy lists), `ipam` (`vrf <name>` for a VRF's), `vpn
  { wireguard openvpn }` (an interface's VPN settings by its name), `certificates`,
  and at the top `objects`, `aaa { user role directory }`, `system { firewall }` (with
  the state). Code reads it by path: `Node.ListAt("firewall/rules/rule")`,
  `LeafAt`, `EntryAt`, `AddEntryAt`, `EnsureAt`; confcheck's routing blocks by
  `blockOf`/`vrfOf`/`protocolOf` (a protocol container is checked with its virtual
  firewall, `routingBlocks`), a VPN entry with its interface (`vpnOf`). The module's `px:table
  "instances"` makes the top level the host's row (`sqlmap` `rootTable`, path key
  `/`; its lists with a `px:parent-column` are its children, those without of no
  row); leafrefs from a list both have to a top-level list are absolute
  (`/host/name`). confcheck's hooks and the actions' handlers of `/instance/<list>`
  serve the host's `/<list>` (`hookFor`, `handlerPath`); `instanceOf` is an entry's
  instance or the top level (`isHost`), `vfOf` its instance alone; web's `instPath`,
  `instNode`, `instNodes` (`web/host.go`) and the GUI's `instPath`/`instAt`
  (`api/config.js`) name either by name. Since 1.2.0 no path names the host as
  `instance <hostname>`, nor a node by its name of before 1.1.0. A tree of 1.0.0 (the host as the
  instance with `is-default`) is migrated where a whole tree is read
  (`datastore.Migrate`, `hostToRoot`, in `Tree.UnmarshalJSON`: the candidate, kept
  commits, copies, backups, bundles), the host's kept ids move with it
  (`migrateEntryIDs`, `datastore.MigrateIDPaths`), and the candidate is written again
  (`migrateHost`, once at the first `tree()`); the data directory is layout 3 and
  copies format 3, 2 still read. The state is `config false` YANG
  (`portitor-state.yang`: `system`, the host's and each instance's `state`; `schema.Node.State`, read-only to every edit, skipped by
  validation, diff and sqlmap), filled by `web/state.go` from the API's live views
  requested as the user (`requestAs`), so tenant-filtered; its leaves are named after
  the agent API's JSON fields, which `datastore.Fill` maps. Not
  in the tree: firewalls, deployments (users, roles and the directory are global lists, `web/globals.go`).
  The GUI and API clients use `/api/config` (`web/configapi.go`): RFC 8040 paths
  (`interface=eth1`, the host's; `instance=guest/interface=eth1`) and RFC 7951 JSON, GET of candidate, running or
  state (`?shallow`, `?with-defaults=report-all`; a set secret marked by an RFC 7952
  annotation `"@leaf": {"portitor:set": true}`), PUT, PATCH, POST (a list keyed by a
  numeric id gets the next one, `assignID`/`nextID`, never reused), DELETE, and
  `?action=` for rename, move and the entries' actions. An action is declared in
  YANG (`action`, its kind `px:action`: view, operation, change or create; typed input
  and output; `schema.Action`) and handled in `web/configactions.go`
  (`registerAction`; an operation that may also run on the whole list, for an entry not saved yet, `registerListOperation`; `TestActionHandlers` holds the two together); `runAction` checks
  the input by its schema (`datastore.ReadValues`) and the user's access, and runs a
  change as an edit (`checkEdit`). The CLI's `tools <path> <action> ...` and NETCONF's
  `<action>` run them through the API in-process (`Env.Action`, `actionAs`). What
  answers a file (a WireGuard peer's or OpenVPN client's config, a certificate
  download, a bundle) fits no other frontend: it is the GUI's alone, not in YANG
  (`registerGUIAction`). The GUI names configuration entries, never their ids
  (`config_ids` are the server's): a virtual firewall by name (`?instance=`, the
  imports' `instance`, `instances` store's `currentName`), the IPAM tree's nodes their
  interface and zone by name, Settings' certificate as `{instance, name}`. A JSON edit takes `""` on a leaf as unset and keeps a secret
  given `""` or left out of a PUT; `null` removes it. Every change is checked by
  `checkEdit`: the user's access by path (`treeAccess`, `tenantTreeCheck`), the
  schema, the hooks of `internal/confcheck` (normalizing on edit, checks per list
  path, once the CRUD's `prepare*`), and the build (`buildProblems`); it may not add
  a problem, and problems it didn't add come back as warnings
  (`X-Portitor-Warnings`, toasted). Server code edits the candidate too: a request's
  as its user, checked like an API edit (`userEdit`: the WireGuard and nftables
  imports, bundles), portitor-config's own with the store's normalizing alone
  (`editConfig`: bootstrap, a new NIC, a firewall's host, Settings), and an HA
  promotion without it (`Store.EditRaw`: the hosts move to the other firewall). An
  import that makes models adds them as rows (`rowWriter`, `sqlmap.Adder`), an entry
  the checks refuse taken out again (`addChecked`). A firewall's or role's rename
  renames the configuration's names of it (leafrefs follow in the candidate; what the live commit names stays until the next commit, so nothing reads what runs as rows: `accessIndex` reads `global.json` alone). A backup
  and the HA replica's copy are a tar archive of the configuration's files (`web/copybundle.go`:
  `encodeCopy`/`decodeCopy`, a manifest with the format, an allow-list of names, read into memory,
  deterministic bytes: the replica's ETag; `snapshotFiles`; a backup is that archive age-encrypted); a restore or a copy makes those the
  candidate and what runs of the global lists (`takeSnapshot`, a backup keeping this installation's
  firewalls), and the replica fetches the live commit's configuration
  (`GET /ha/v1/commits/<n>`). The archive is `GET /ha/v2/bundle` (a primary before 1.0.0 has none:
  the replica says to update it), and a backup of a release before 1.0.0 (a database file) is
  refused. A copy without `global.json` or `entry-ids.json` is refused before anything changes, and
  its ids (`entry-ids.json`, `ids.json`) never lower the highest this installation gave. The data
  directory is `Config.Dir()` (the directory of `db.path`): `checkLayout` (in `core`) refuses one
  without `layout.json` that has the files or the database of a release before 1.0.0 ("update to
  1.0.0 first") or one of a higher layout, and gives a new one its `layout.json`; `Ready()` makes
  every file and the first firewall (`ensureFirewall`). A `portitor.db` left there is never read
  or removed.
- **Global lists and the scoped commit** (`web/globals.go`; design in
  `dev/design-no-database.md`): `globalLists` are top-level lists whose running
  state is `global.json`, not the live commit's file (`treeBackend.Running`
  overlays them; a backup and the replica's copy carry it), so they commit alone and at once (`CommitOptions.Scope`,
  `commitScoped`: only those lists leave the candidate, a firewall whose document
  changes is deployed, a failed deployment is a warning) and a pending commit's
  rollback doesn't take them along. `treeResource`
  (`web/treeresource.go`) serves the old per-table routes over such a list.
- **Revert** sets the candidate back to running (`Store.Discard`), the live commit's
  configuration (`<db dir>/deployed/<commit>-config.json`, `liveCommit`); the newest
  `snapshotKeep` are kept, with each firewall's live document
  (`<commit>-<firewall id>.json`). A document can't be turned back into a tree.
- **Live data** (status, leases, neighbours, counters, logs) is fetched from the
  agent per request and filtered per tenant (`filter*` in `web/tenancy.go`).
  Logs are polled with `after` cursors from the agent's ring buffers
  (`logring.go`). Streams (capture, trace, connections) are proxied as
  they come, and the console is a WebSocket passed through both ways
  (`web/console.go`).
- **Frontend serving:** a dev build reads `web/static` from disk (`fs_dev.go`),
  so `npm run build` takes effect without a Go rebuild; `-tags release` embeds
  it (`fs_release.go`). The SPA is built with a relative base and runs under
  index.html's `<base>` (`utils/base.js`: `BASE`, `apiURL`): every API, WebSocket and
  router path starts with it, and the capture worker gets it as its name. Pinia stores (`stores/`): `auth`, `deploy` (polls the
  agent's status and rule counters, and the uncommitted changes, which a write
  rechecks through `changed()`), `instances` (the virtual firewalls from the tree, the selected one by name,
  `currentName`), `objects`.

## Invariants

References are kept in step by the schema (leafrefs follow a rename,
`datastore.Tree.Rename`) and by `internal/confcheck` (renames into lists of plain
names, `renameIfaceRefs` and the like; deletes of what is in use refused by the
checks). The configuration is the tree alone; its
rows (`confview`) are a view that code reads, never edits.

- **The agent trusts nothing.** It re-runs `fwconfig.Validate` before rendering.
  Anything that ends up in a config file must be validated there: names by regex,
  addresses by `netip`, comments without control characters. nft strings cannot
  escape quotes, so `render.comment` replaces them.
- **Rendering is pure** (no I/O) so the preview is exactly what apply writes. Don't
  put volatile data (timestamps, generation) in rendered files; unchanged config must
  render byte-identical. Downloaded IP list contents are volatile: the ruleset only
  declares the sets and `include`s the list's elements file
  (`<state_dir>/iplists/<key>.nft`, `render.IPListKey`), which the agent writes on download and creates
  empty before a ruleset that includes it is checked or loaded.
- **All commands that change the system go through `agent.Runner`** (exec, dry-run,
  or fakes in tests); a dry run, like exec, refuses a finished context. Reconcile
  logic is planned as pure functions over parsed `ip -j` output (`netstate.go`) and
  unit-tested that way. Outside the Runner: rendered files (`writeFile`, skipped in
  dry-run), the agent's own state under `state_dir` (written in dry-run too), and the
  console and command tasks, which start their processes directly.
- **Apply order:** each instance's ruleset is loaded right after its namespace
  exists, before interfaces move in or come up and before forwarding is turned on.
  Rules match interfaces by name (`iifname`), so they need not exist yet; only `lo`
  is matched by index.
- **Rule order in a chain:** the IP options drop (`fwconfig.Instance.DropIPOptions`,
  from the settings' `drop_ip_options_*` (Firewall → Options) for every instance; input and forward, input
  sparing IGMP; counter `render.DropIPOptions`, declared only then), the IDS copy
  (input and forward, `writeIDSCopy`), established/related, invalid drop, loopback and
  essential ICMP, anti-lockout and the services' auto accepts
  (`render.AutoInputRules`; BGP's from its neighbours' addresses only, OSPF's on its
  non-passive interfaces; their sources are sets `render.AutoSetName`, which Hosts &
  prefixes lists read-only), then the user's rules; in forward, the accept of port
  forwards (`ct status dnat`) comes after the user's rules, so a rule can drop what a
  DNAT would let in; then the policy. A forward rule's SYN proxy (`fwconfig.SynProxy`,
  `render/synproxy.go`) is the exception: its SYNs are untracked in
  `prerouting_synproxy` (priority raw; not to the firewall's own addresses), its
  `synproxy` statement comes before the invalid drop (it takes the client's ACK, which
  conntrack finds invalid without `nf_conntrack_tcp_loose`, off in such a namespace),
  and the output chain accepts what synproxy sends from the client's and server's
  addresses, before its invalid drop too (the SYN cookie is invalid to conntrack),
  the server's SYN with the rule's counter, log and `ct mark`. Before the chains, an
  interface's strict reverse path check (`fwconfig.Interface.RPF`, `render/rpf.go`:
  chain `prerouting_rpf` at priority raw, `fib saddr . iif`; a VRRP device by its
  parent's name, refused in a VRF; counter `drop_prerouting_rpf`, `ChainDrops.RPF*`
  under `prerouting`) drops spoofed sources, and `forward_mss` (priority mangle,
  `render/mss.go`) lowers the forwarded SYNs' MSS on the interfaces with
  `MSSClamp` (`rt mtu` going out, `Interface.MSSClampIn` coming in, or the fixed
  `MSSClampValue`). The input auto accepts stay first so a rule
  that closes an interface to the firewall keeps the DHCP and DNS enabled on it.
  The output chain has auto accepts too, before the user's rules: the BGP sessions
  FRR opens to its neighbours (TCP 179), what OSPF sends (IP protocol 89,
  `render.OSPFOutputMatches`), VRRP's advertisements (IP protocol 112) and BFD's
  control packets (UDP 3784, on the interfaces with BFD).
- **The agent owns** the `inet firewall` table in each namespace, every `fw-*`
  namespace, routes with `proto 99`, root-namespace virtual interfaces listed in
  `managed.json`, and the root and ingress qdiscs of its instances' interfaces with
  their `ifb-<name>` devices (`fwconfig.IFBName`; interface names may not start
  with `ifb-`), and the VRRP macvlan devices (`fwconfig.VRRPDevices`; names may not
  start with `vrrp4-` or `vrrp6-`), the OpenVPN tun devices (an adaptive server's TCP
  one is `fwconfig.OpenVPNTCPDevice`; names may not start with `ovt-`) and the drop-ins of the VFs' OpenVPN units
  (`/run/systemd/system/portitor-openvpn@*.service.d`), the xfrm
  devices of the ipsec interfaces and, through each instance's charon, the XFRM
  state and policies in its namespaces, and the Jool instance `fwconfig.JoolInstance` in
  each namespace, its loop devices (`n64-*`) and the `ip rule`s with protocol 99
  (NAT64's IPv4 ones, the VRF source rules at `agent.VRFSourcePref`, the policy
  routes' at `fwconfig.PolicyRouteTable(i)` and an HA pair's at 1000-1002), the
  boot-time policy `inet portitor_early` (`render.Early`, loaded by `portitor-agent early`
  from `portitor-early.service` before the network, from `agent.yaml` alone; removed by
  `dropEarly` right after `applyLocked` loads the default instance's ruleset, a failed
  removal an apply error), the netdev table `portitor_gate` and its second layer, the `inet`, `arp` and
  `bridge` tables `portitor_gate` (`render.GateFamilies`), with the policy routes' tables,
  and, without EVPN, the all-zero forwarding entries (flood list) of its vxlan devices,
  and the systemd `.link` files `10-portitor-*.link` in `Paths.LinkDir` that name the
  host's physical NICs at boot (rendered from `<state_dir>/nic-names.json`,
  `render.NICLinkFile`; see NIC names). Leave everything else alone (docker, libvirt, other tables).
  Accept rules set the connection mark (`ct mark`) to the rule's id, so the
  rule counters (`render.RuleCounter`) count whole connections; the id is the low
  24 bits (`render.RuleIDMask`, every read `ct mark and 0x00ffffff`), the top 8
  application matching's (see Application matching); the agent owns
  `ct mark` in its namespaces, the NFQUEUE `render.AppQueue`, and the conntrack labels (`ct label`, a VRF's bit,
  `Instance.VRFLabel`). Log statements send to nflog group
  `render.LogGroup`, never the kernel log, with a prefix `render.ParseLogPrefix`
  reads; the agent listens on that group in each namespace whose ruleset logs.
- **Commit-confirm:** the rollback target is the last *confirmed* document; a second
  apply while one is pending keeps it (portitor-config refuses one, the agent allows
  it). `rollback.json` is written before an apply with confirmation changes anything
  (the apply fails if it can't be), and removed only once the target is restored or
  the change confirmed: a crash or a failed rollback leaves it for the next start. A
  failed rollback keeps the change pending and retries. `RolledBack` means the
  restore succeeded; `RollbackErrors` says it didn't.
- **Secrets:** fields tagged `json:"-"` (the agent token, the HA pair's and witness's
  secrets, password hashes, TOTP secrets and recovery code hashes, LDAP bind
  passwords) never reach the browser; a `treeResource`'s `PUT` (firewalls, the directory)
  merges the body onto the stored row, so those fields can't be overwritten through
  it either. In the tree a secret is a `px:secret` leaf (WireGuard private/preshared
  keys, TSIG secrets, DNS blocklist keys, DNS update provider settings, IP list
  passwords and API keys, imported certificates' and CAs' keys, OpenVPN's tls-crypt
  key, ...), never read back over `/api/config` (only marked as set) and kept when a
  write leaves it out; the GUI writes it as `new_<leaf>` (empty keeps it) or
  `clear_<leaf>` (`treeApi`'s `secretsOf`). In the document a secret is a field
  tagged `secret:"true"` (`secret:"provider"` for a DNS provider's settings), which
  `fwconfig.Document.Redacted` masks for the deployment history;
  `TestSecretsTagged` fails on a field that looks secret without the tag.
  A BGP password, OSPF MD5 key or IS-IS password is in frr.conf, so that is a `Secret` file
  `Bundle.Redacted` masks; so are snmpd.conf and openvpn.conf (the tls-crypt key).
  The document carries OpenVPN's users' bcrypt hashes (and, with two-factor login,
  TOTP secrets) and the LDAP bind passwords,
  redacted in history like the other secrets.
  Deployment history stores a redacted document. The exceptions are the backup
  download (`web/backup.go`): the configuration's files, age-encrypted with the user's
  passphrase; and a WireGuard peer's client config (`render.WireGuardClientConf`),
  with its generated private key and preshared key; an OpenVPN client config
  (`web/openvpn.go`), with the server's tls-crypt key; and the agent's
`GET /v1/certificates/<instance>/<name>`, an ACME certificate with its key for
the certificate portitor-config serves, chosen under Settings
(`settings.web_certificate_id`, `web/tlscert.go`). API answers are
  `Cache-Control: no-store`. IP list credentials go over `http://` only to loopback
  (`fwconfig.PlainTextCredentials`, checked when saving), and a download never
  follows a redirect that would take them to another host or from https to http
  (`iplist.CheckRedirect`).
- **Rules match interfaces by name.** Rule and NAT interface lists hold interface
  names (link ends included) and interface zone names of the instance; an
  interface zone is a group of zero or more interfaces. An empty list matches
  *any* interface, so a list must never lose entries silently: renaming an
  interface, link end or zone rewrites the lists (confcheck's `renameIfaceRefs`), deleting one
  that a rule uses is refused, and a non-empty list that resolves to no enabled
  interface (`Instance.MatchInterfaces`) makes the renderer skip the rule. An
  interface matches its VRRP devices too (`Instance.AddVRRPDevices`, in
  `MatchInterfaces` and the auto rules): what is sent to a virtual router's MAC
  address arrives on its device.
- **Interface addresses** are on the interface (`interfaces.addresses`): CIDRs with a
  host part (`fwconfig.ParseInterfaceAddress`; any address of a /31, /32, /127,
  /128), unique within the instance. IPAM does not assign them; `ipam.Tree` lists
  them, and their prefixes, as `auto` nodes (id 0). A DHCP or RA prefix is served on
  the interface with an address of the same prefix.
- **Delegated addresses** (`fwconfig.Delegated`, `<wan0>:2000::1/64`) are relative
  to the prefix wan0's DHCPv6 client gets delegated, known only on the agent.
  They stay in the document; `render.Render` resolves them from
  `Options.Delegated` (`Document.ResolveDelegated`, which leaves out what is not
  delegated yet), so rendering stays pure in (document, options). A changed
  prefix applies the current document again (`Agent.onPDChange`). They are
  allowed in interface addresses, RA prefixes and RDNSS, and DHCP subnets (prefix,
  range, DNS servers); the builder adds an RA for each delegated /64, with SLAAC
  unless `interfaces.delegated_slaac` is off, and with `delegated_dhcp` a DHCPv6
  subnet whose range is the interface's host parts (`delegated_range_*`, "::1000")
  in the delegated form (`<wan0>:1::1000/128`, `delegatedRA`); renaming the delegating interface
  rewrites them (confcheck), deleting or moving it is refused.
- **Named hosts/prefixes never reach the agent.** `builder.Build` expands names
  (`netobj`) and drops a rule it cannot resolve; an object with no addresses is an
  error, never an empty list (an empty address list matches *any*). Entries are
  stored by name, so renaming an object rewrites them (leafrefs) and deleting
  one in use is refused. A new address field that should accept names is a union with
  leafrefs to `host/name` and `address-list/name` in YANG (as `allowed-ips`), and is
  expanded in the builder.
- **Address lists** (`address_lists`) hold addresses, CIDRs and
  names of hosts and other lists; they share one namespace with `address_objects`, so any address field takes either by name, and `netobj.New(objs,
  lists...)` resolves both (a loop is an error). In a filter rule's source or
  destination the builder writes a list as `$name` and adds it, expanded, to
  `Instance.AddressSets`; the renderer declares one set per IP version
  (`render.AddressSetName`) and leaves out a version the list has nothing of
  (`dropEmptySets`). Anywhere else it is expanded like a host. Renaming one, or a
  host it holds, rewrites the entries (leafrefs); deleting
  one in use is refused.
- **Services never reach the agent either.** A rule's `services` list names
  custom services (`services` table) and predefined ones (`netobj.Predefined`);
  `builder.Build` expands them into `fwconfig.ServiceMatch`es (tcp/udp/sctp
  ports, icmp/icmpv6 type and code, ip protocol number) and drops a rule it
  cannot resolve (an empty list matches *any* protocol). The renderer writes
  one nft rule per match and IP version (`fwconfig.Rule.Matches`). A custom
  name can't be a predefined one. Renaming one rewrites the rules
  (leafrefs); deleting one in use is refused. NAT keeps its own
  protocol and port list, with numbers, ranges and the built-in port names
  (`fwconfig.Services`), which the agent resolves.
- **IP lists reach the agent as references.** A filter rule's address list may hold
  `@name` (not NAT, not other address fields): it matches either IP version and
  renders as the list's `<key>_v4`/`<key>_v6` set (`render.IPListKey`: the name, or a hash of a name nft would not take). One nft match takes one operand, so a
  list with literals and IP lists renders one rule per operand. Renaming a list
  rewrites the rules (leafrefs); deleting one a rule or task uses is refused.
- **VPN users and roles reach the agent as references** (`fwconfig/vpnmatch.go`,
  `render/vpnsets.go`, `internal/agent/vpnsets.go`, `confcheck/vpnrefs.go`): a filter
  rule's (or policy route's) address may be `user:<name>` or `role:<name>`
  (`fwconfig.VPNRef`; format `vpn-ref` in `rule-address`, so no host may be named so,
  `netobj.IsName`), matching either IP version as the sets `render.VPNSetName`, filled
  by an include of `Paths.VPNSetFile` as an IP list's are. The builder copies the
  roles the rules name into `Document.VPNRoles` (members by name, the mapped
  directory groups). The agent writes the files from the live OpenVPN (`status 3`) and
  IPsec (`list-sas`, a session's `remote-vips`) sessions, a role's by its members and
  by the groups `vpnAuth` kept at the user's login, and reloads the changed sets
  (`syncVPNSets`): on an OpenVPN client's connect or disconnect, after an apply, and
  every `vpnSetPoll`; when a server can't be asked the sets are left as they are.
  An address that leaves a set has its connections ended in the namespaces of the
  rules that used it (`dropConnections`, conntrack by netlink, as the connections
  view's flush). A directory user's groups are kept in `<state_dir>/vpn-groups.json`
  (`vpnAuth.loadGroups`), so a role matches them after a restart.
  `prepareVPNSets` writes them, from the last sessions, before a ruleset is checked.
  A rename of the user or role rewrites the rules (confcheck); a role a rule names
  can't be deleted; a user need not exist (a directory user is copied in after their
  login). WireGuard peers are not matched this way.
- **Routing objects and BGP** are per instance: prefix lists, AS
  path and community lists and route maps (`route_*` tables, entries as JSON),
  `bgp_configs` (one per instance and VRF), peer groups and neighbours (each of
  the main table's BGP or a VRF's, `vrf_id`; see VRFs). They refer to each
  other by name, as FRR does: renaming one rewrites the references
  (leafrefs), deleting one in use is refused, an entry never moves to another
  instance, and a new reference field is a leafref. Off (the default),
  the builder leaves BGP out of the document; the objects are left out unless BGP
  or OSPF is on (`Instance.FRRRunning`), and with neither (nor VRRP or BFD) the agent stops FRR. A
  neighbour's update source may name an interface; renaming the interface
  rewrites it (`renameIfaceRefs`). FRR runs zebra, staticd, bgpd, ospfd, ospf6d, vrrpd and bfdd as the
  instance needs them (the daemons file); static routes stay the agent's (kernel
  routes), so "redistribute static" renders as `redistribute kernel`.
- **OSPF** is per instance and version (2: OSPFv2, IPv4,
  `Instance.OSPF`; 3: OSPFv3, IPv6, `Instance.OSPF6`): `ospf_configs` (one per
  instance, version and VRF) and `ospf_interfaces`, by interface name (link ends
  included), which a rename rewrites and a delete of is refused (confcheck).
  Its route maps are leafrefs. Area ids are stored
  dotted. OSPFv2's network statements and interface areas are exclusive, as in
  FRR.
- **IS-IS** (`fwconfig/isis.go`) is per instance: `isis_configs` (one
  per instance and VRF) and `isis_interfaces`, by interface name (link ends included), which
  a rename rewrites and a delete of is refused (confcheck). One
  isisd process (`fwconfig.ISISTag`) for IPv4 and IPv6; its route maps are
  leafrefs. IS-IS is LLC frames, not IP: no auto rules, and on a WireGuard
  or 6in4 interface (`fwconfig.ISISLayer3`) it may only be passive.
- **VRRP** (`fwconfig/vrrp.go`) is per instance: `vrrp_routers`, on
  an interface by name (link ends included; confcheck rewrites it on a rename,
  and refuses its delete), with IPv4 and IPv6 virtual
  addresses in the interface's static prefixes (IPv6 also link-local). FRR's vrrpd
  runs them (they start FRR, `Instance.FRRRunning`); the agent makes one macvlan
  device per virtual router and IP version (`fwconfig.VRRPDevices`: virtual MAC,
  the addresses as /32 or /128, random link-local), created protodown so vrrpd
  alone turns it on, and sets `arp_ignore` 1 on its interface
  (`internal/agent/vrrp.go`); the device is in its interface's VRF
  (`VRRPDevice.VRF`, and `Instance.VRFOf` knows it). A disabled row is shut down
  in FRR, not left out.
- **BFD** (`fwconfig/bfd.go`) is per instance: `bfd_interfaces`, by
  interface name (link ends included; `renameIfaceRefs` rewrites it, removing the
  interface removes it), each a bfdd profile (`fwconfig.BFDProfile`). Static routes,
  OSPF interfaces and BGP neighbours and peer groups have a `bfd` flag, used only on
  an interface with BFD (`Instance.RouteBFD`, `NeighborBFD`, `BFDOn`; a disabled row
  is left out, so it is the switch); a BGP neighbour gets its peer group's flag per
  neighbour, never on the group in frr.conf. A static route with BFD is staticd's
  (frr.conf `ip route ... bfd profile`, its metric the distance), not the agent's
  kernel route (`Instance.KernelRoutes`), so "redistribute static" then also renders
  `redistribute static`.
- **NAT64** (`fwconfig/nat64.go`): one prefix per instance, used by DNS64 (named.conf),
  PREF64 (the RAs) and Jool. An interface's `xlat464` flag puts PREF64 and DHCPv4
  option 108 on it, and, with Jool, is where packets to the prefix may come in: Jool
  takes them at prerouting (dstnat + 25), before the forward chain, so the ruleset's
  `prerouting_nat64` chain (priority mangle) drops the rest. Each such interface has
  a loop device (`fwconfig.NAT64Devices`, `n64-<name>`; interface names may not start
  with `n64-`): a dummy whose tc egress redirects to its own ingress, a pool4 address
  (from `Pool4`, default `192.0.0.0/29`) that Jool picks by the packet mark the
  NAT64 chain sets on the interface's packets, and a rule `from <address> iif lo`
  (proto 99, table and preference `NAT64TableBase` + i) routing Jool's output into
  the device. The translated IPv4 comes back in on it and is forwarded like any
  other: `MatchInterfaces` adds the loop device to a rule naming its interface. The
  mark is cleared there (a shaper marks only unmarked packets). Replies don't loop:
  the reverse NAT at dstnat gives them the pool4 address and Jool takes them, so the
  NAT64 chain sends them through `nat64_reply` (the forward chain's policers, shaper
  marks and reply counters; Jool keeps the mark). The default pool is masqueraded
  (`writeNAT64Masquerade`); one of the user's is the NAT rules'. The agent makes
  Jool's instance again when the NAT64 (prefix, pool, interfaces) differs from
  `<state>/nat64.json` or it isn't running (`planNAT64`), and keeps the devices,
  rules and tables (`planNAT64Devices`, `planNAT64Rules`).
- **ACME proxy** (`fwconfig/acmeproxy.go`, `internal/acmeserver`,
  `internal/agent/acmeproxy.go`): per instance
  (`instances.acme_proxy_*`, `interfaces.acme_proxy_serve`, `acme_proxy_policies`),
  an HTTPS ACME server in the instance netns on `Port` (auto input rule "acme proxy",
  from the policies' sources, `ACMEProxy.Clients`). A name is allowed by the first
  policy (by name) that matches it and the client's address (`ACMEProxy.Policy`);
  the agent checks HTTP-01 from the instance (every address the name resolves to
  must be in the policy's sources) and orders upstream for the client's CSR with
  the policy's `Challenge`: DNS-01 through its DNS update client (`DNS01`, copied in
  by the builder, redacted in history), or HTTP-01 on its `Interface`, answered by
  certManager's `http01Server` with port 80 opened as for a certificate
  (`ACMEProxy.HTTP01Interfaces`, the `acme_http` set). lego picks one challenge per
  order, so the names of one order must share it. A new order starts the upstream authorization at once
  (`acme.Authorize`) so finalize (`acme.ObtainForCSR`) reuses it: lego clients wait
  only 30 s. Upstream calls share `certManager.order`. The clients' accounts, the
  self-signed certificate and the issue log are in `<state_dir>/acmeproxy/<instance>`;
  orders only in memory.
- **Certificate authorities** are the firewall's: the top-level list
  `certificate-authority` (no table; made by its `generate` action or imported with
  their key, `normalizeCA`), kept in the configuration and never deployed (a signed
  chain carries its CA). An instance's certificate may not be a CA (`isCA`). A new
  certificate (`generate`, `acme.MakeCertificate`) is self-signed or signed by one of
  them (`signed-by`, `firewallCA`; global admins only).
- **DNS blocklists** (`fwconfig/dnsblocklist.go`, `internal/dnsblocklist`,
  `internal/agent/dnsblocklists.go`, `web/dnsblocklists.go`, Services → DNS →
  Blocklists) are per instance (`dns_blocklists`; `instances.dns_blocklist_allow`):
  response policy zones in BIND, `<name>.rpz.invalid`, in named.conf's
  `response-policy` (the allowed names' zone `fwconfig.RPZAllowZone` first, rendered,
  `InstanceFiles.RPZAllow`; then the lists, each `policy` its action). A list's zone
  file is volatile, like an IP list's: the agent writes it in `InstanceFiles.RPZDir`
  (named's working directory, `render.Paths.RPZFile` as named sees it), empty before
  named starts (`prepareDNSBlocklists`), downloads it on apply when its URLs or key
  changed and then every `Refresh` minutes on a timer, with ETag/Last-Modified
  (`<state_dir>/dnsblocklists/<instance>/<name>.json`), and reloads named only when it
  changed. A download never reaches BIND as it is: only names checked by
  `dnsblocklist.Parse` are written, each `name CNAME .` (no `$INCLUDE`, redirects or
  passthru from a feed). The key (`Key`, URLhaus's Auth-Key) fills `{key}` in the URLs,
  over https only; it is a secret (`px:secret`) and
  redacted in history and in errors.
- **IDS** (`fwconfig/ids.go`, `render/suricata.go`, `internal/agent/ids.go`,
  `internal/idsrules`, Firewall → IDS; design `dev/design-app-id.md`, phase 1):
  Suricata per instance, the default instance's too (`Units.Suricata`,
  `portitor-suricata@<name>`, the distribution's `suricata.service` kept masked),
  reading NFLOG group `render.IDSLogGroup` in IDS mode: a copy, it never decides
  what passes. What it sees is chosen by the rules: an input or forward accept
  rule with `ids` (`Rule.IDS`, `Instance.IDSRules`; only with the instance's IDS
  on, an id required) copies its first packet (`log group`), and `writeIDSCopy`,
  before the established accept in input and forward, copies every later packet
  of the connections whose `ct mark` is such a rule's id, both ways. Its
  `suricata.yaml` (`<etc>/suricata/<name>/`) is rendered (HOME_NET the
  `home-net` or the interfaces' prefixes, `IDSHomeNet`; Lua rules and dataset
  files off, as the ruleset is downloaded); a change restarts it. The ruleset is
  the firewall's (`Document.IDSRuleset`, the host's `ids ruleset-url`, set by the
  builder when an instance has an IDS): volatile like an IP list, downloaded by the
  agent into `Paths.IDSRulesDir` (empty files before the first,
  `idsrules.Prepare`) on apply when never downloaded or its URL changed, and by a
  task of kind `ids-ruleset` (`fwconfig.TaskIDSRuleset`), with `ruleset.json`
  beside it; a new one is reloaded (SIGUSR2, the unit's `ExecReload`). Alerts go
  to the journal as EVE JSON (syslog identifier `render.IDSSyslogIdentifier`),
  followed like the DNS query log (`followJournal`) into a ring:
  `GET /v1/ids/alerts`, filtered per tenant (`filterIDSAlerts`), the log panel's
  IDS alerts tab.
- **Application matching** (`fwconfig/app.go`, `render/app.go`,
  `internal/agent/suricata_app.go`; design `dev/design-app-id.md`, phase 2, "As
  built"): an input or forward accept rule's `application` (and `on-unknown`) accepts
  a TCP or UDP connection provisionally, its mark `render.AppPending|id`, and queues
  it to the instance's own Suricata (`Units.SuricataApp`,
  `portitor-suricata-app@<name>`, NFQUEUE, apart from the IDS's NFLOG one; rendered
  `suricata.yaml` and `portitor-app.rules` in `InstanceFiles.SuricataApp`'s directory),
  which sets the application in the identified packet's mark (`render.AppMask`). The
  filter chains store it in `ct mark` and decide on a packet in the original
  direction (`writeApp`): allowed settles it (`render.AppSettled`), anything else
  jumps to `app_after_<id>`, the following rules rendered as they are (`writeRuleIn`'s
  `after`), ending in the rule's app-drop (`CounterAppDrop`, log action
  `render.ActionAppDrop`). Later packets are queued at prerouting and output
  (`appQueueChains`), with `bypass` unless `firewall application fail-closed`. The
  applications are `fwconfig.Applications` (their numbers in the mark: append only),
  the YANG typedef `application` the same (`TestApplications`). The connections view
  shows them (`agentapi.Connection.Application`).
- **DHCP server** (`internal/dhcpd`, `render/dhcpd.go`, `internal/agent/dhcprepl.go`;
  design in `dev/design-ha-cluster.md`): Portitor's own, one process per instance with
  DHCP subnets or RAs (`render.DHCPDRunning`), the default instance's too
  (`Units.DHCPD`, `portitor-dhcpd@<name>`;
  config `<etc>/dhcpd/<name>/dhcpd.json`, a directory because a file's bind mount
  wouldn't see the rename that replaces it; lease log `<state>/dhcpd/<name>`; control
  socket `<run>/dhcpd/<name>/control.sock`, `dhcpd.Query`). The unit enters the
  namespace by `netns-exec` and drops to `portitor-dhcp` by `setpriv`, with
  `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW` alone: the agent, as root, never parses a
  client's packet. A change of config is a reload (SIGHUP), which keeps the leases; a
  socket opens on an interface once it is up, and again when the device is recreated.
  Before an offer an address is checked by ARP; one another host answers for is held
  from offers (`conflicts`), never from the client that answers for it itself, so a
  client keeps an address the store doesn't know (after a failover) when it renews.
  The leases (`GET /v1/leases`) come from the control socket. On an HA pair the active
  host's agent long-polls each server's changes and posts them to the peer's agent
  (`POST /v1/ha/dhcp`, the pair's secret), which applies them to its server
  (`takeDHCPLeases`: only a standby, only at a term no older than it has seen); a new
  binding's reply waits up to 100 ms for that acknowledgement, renewals go in batches
  within 1 s, a failed batch is followed by a snapshot, and the newer copy of a lease
  wins (`Lease.Updated`). The standby's server never answers: its gate is closed. The
  DHCPv6 server DUID comes from the instance's name (`render.DHCPServerDUID`), the
  same on both hosts. The client tests are table-driven over the wire format
  (`v4_test.go`, `v6_test.go`).
  The same process sends the IPv6 router advertisements (`Instance.RA`, `dhcpd.json`'s
  `ra`; replacing radvd, with radvd's defaults: M/O flags, prefixes, RDNSS, DNSSL,
  PREF64, the source link-layer address): a raw ICMPv6 socket per interface, bound to
  it, hearing router solicitations alone (hop limit 255 checked), answered after up to
  500 ms to the solicitor, or to all nodes when several asked; unsolicited ones every
  198-600 s, the first three at most 16 s apart, again on a reload, a recreated
  interface and an HA takeover (control op `advertise`), multicast ones at least 3 s
  apart, always from the interface's link-local address once DAD is done. A prefix
  taken out of the config (a new delegated prefix) is advertised for 2 h with a
  preferred lifetime of 0, and an interface taken out gets a last RA with every
  lifetime 0; a process that stops sends none, so a restart or an HA standby never
  withdraws the router.
- **Host resolver** (`fwconfig/resolver.go`, `render/resolvconf.go`, `agent.onDHCPChange`):
  the default instance's `/etc/resolv.conf` (`Paths.ResolvConf`) is the agent's only when
  the instance has `resolver-servers` and/or `resolver-from-dhcp` (absent: the file is not
  ours, as on installs from before). From the DHCP lease of the interface with
  `dns-from-dhcp` (shared with the DNS server's upstream; in the lease's order) while it has
  DNS servers, else the servers; with neither the file is left alone, never written empty.
  A lease change rewrites it outside an apply. A DHCP resolver whose interface is gone
  (WAN made static) falls back to the servers in the builder, no error. `portitor-config
  bootstrap --dns` / `--dns-from-dhcp` set it, from the installer's DNS servers field.

- **NTP** (`fwconfig/ntp.go`, `render/chrony.go`): chrony per instance
  (`instances.ntp_*`), its servers JSON. The default instance's chrony.service sets
  the host's clock; a virtual firewall's `portitor-chrony@` runs `chronyd -x` (the
  clock is the host's; netns-exec drops CAP_SYS_TIME). It answers clients on the
  interfaces with `ntp_serve` (the auto input rule "ntp server", like
  `dns_listen`), of those the `ntp_allow` prefixes (chrony `allow`; names expanded
  by the builder; leafrefs in YANG), or `allow all` when empty. chronyd can't
  reload: a changed chrony.conf restarts it. The NTP page's Info tab is `GET
  /v1/ntp` (`internal/agent/ntp.go`): chronyc on the host through each chronyd's
  command socket (`InstanceFiles.ChronySocket`, a VF's in
  `<run_dir>/chrony/<instance>`, made by the agent for the chrony user and
  mounted into that instance's unit alone).
- **SNMP** (`fwconfig/snmp.go`, `render/snmpd.go`, `web/snmp.go`): net-snmp's snmpd
  per instance, read-only (`instances.snmp_*`, `snmp_users` for SNMPv3). The default
  instance's runs as `snmpd.service`; a virtual firewall's `portitor-snmpd@` in its
  namespace, with its persistent directory (engine id) `<state_dir>/snmp/<instance>`,
  made by the agent for `Debian-snmp`. It answers on the interfaces with
  `snmp_serve` (the auto input rule "snmp"), from the `snmp_allow` prefixes (the
  rule's source set `snmp_clients`, and the community's sources; names expanded by
  the builder; leafrefs in YANG). The community and the users' passwords are
  secrets (`px:secret`); snmpd.conf is a `Secret` file (0600, read by snmpd as root
  before it drops to its user, so a change restarts it), removed when SNMP is off.
  The default instance's snmpd is also the AgentX master (`master agentx`, socket
  `fwconfig.SNMPAgentXSocket`, owned by snmpd's user and open to the group
  `portitor`) of portitor-config, which serves the YANG state there
  (`web/snmp_agentx.go`, PORTITOR-MIB under `snmp.base_oid`, net-snmp's playpen
  until a PEN), from the state tree asked as a global viewer and cached 10 s
  (snmpd waits about 1 s for a subagent). A new state leaf needs its number:
  `TestRegistryAndMIB` fails until `go test ./internal/snmp/mib -update` gives it
  one. `PORTITOR_SNMPD_TEST=1` runs the session against a real snmpd.
- **Syslog** (`fwconfig/syslog.go`, `render/rsyslog.go`, `internal/agent/syslog.go`,
  `web/syslog.go`, Services → Syslog) is the firewall's: the top-level list
  `syslog-server`, which the builder gives each firewall's default instance (`Validate`
  refuses another's), written by global admins only, so an HA pair's secondary sends to them
  too. rsyslog (`units.default_rsyslog`, masked by the install until used) reads the
  journal (imjournal) and only forwards, a queue per server; its config replaces
  `/etc/rsyslog.conf` and a change restarts it. Servers are addresses, not names, so
  the output chain accepts what goes to them (auto rule "syslog",
  `syslogOutputRules`). The whole journal (`POST /api/agent/journal`) holds every
  instance's logs: global admins only; `GET /api/agent/syslog` is `readsEverything` in `routePolicy`.
- **OpenVPN** (`fwconfig/openvpn.go`, `render/openvpn.go`, `internal/agent/openvpn.go`,
  `web/openvpn.go`, VPN → OpenVPN): an interface of kind `openvpn`, any number per
  instance (`Instance.OpenVPNServers`; two may not listen on the same port and
  protocol on a shared interface, `OpenVPNListenConflict`), with the server in
  `ovpn_*` columns (`fwconfig.OpenVPN`). The interface is a
  persistent tun device the agent creates and addresses (`ip tuntap`); OpenVPN attaches
  to it (`ifconfig-noexec`, `disable-dco`). One process listens on one protocol, so the
  adaptive mode (the default: UDP, TCP for clients where UDP is blocked) runs two:
  `Document.Expand` gives the interface the UDP process and adds the TCP device
  (`OpenVPNTCPDevice`, `Parent` the interface) with the TCP tunnel's own addresses
  (`OpenVPN.TCPAddresses`, `interfaces.ovpn_tcp_addresses`, apart from the UDP
  tunnel's; `Pools` each device's prefixes, the other's in `Prefixes` pushed as
  routes); `MatchInterfaces` and the auto
  rules add it to a list naming the interface (`AddOpenVPNDevices`). A unit, config
  (`InstanceFiles.OpenVPNConf`) and management socket per device: the default
  instance's `openvpn-server@portitor-ovpn-<device>` from `/etc/openvpn/server`, a VF's
  `portitor-openvpn@<instance>-<device>` (instance names have no dash), whose
  ExecStart and the instance's bind mounts are a drop-in the agent writes in
  `/run/systemd/system` (`render.OpenVPNDropIn`, a Bundle file; `daemon-reload` when
  one is new or removed, `applyOpenVPN`), since systemd can't split the unit's name;
  without it the unit has no ExecStart. The units of before (one per protocol,
  `Units.OpenVPNLegacy`) are stopped and their configs removed (until 1.3.0). Auto rule `openvpn <name>` on `Listen`. No script runs: the agent
  is the management client (`management-client-auth`, socket
  `<run_dir>/openvpn/<instance>/<device>.sock`) and checks each login against
  `Users` (all of portitor-config's users: a local one's bcrypt hash, a directory
  one's `LDAP`, with `TwoFactor` their TOTP secret, the code sent with the password
  by the client's `static-challenge` (SCRV1, `splitChallenge`), each step good once; with `ovpn_require_role` the non-members `Denied`, all of them when the
  role is gone; an instance admin's role is always their VF's, `tenantTreeCheck`) and
  then the document's `Directory` (see Directory), a directory user of the required
  role's mapped groups (`RoleGroups`) counting as a member; it reports the users it
  let in that portitor-config doesn't have (`GET /v1/directory/logins`), kills sessions of users no longer allowed on
  apply, and restarts OpenVPN when the certificate's files change (`watchCert`). The
  certificate is an instance certificate by name (`confcheck` `checkOpenVPN`), read
  from `Paths.CertificateDir`; the client config's CA is the chain's root
  (`GET /v1/openvpn/<instance>/<interface>/ca`; without the interface the first server's). A bundle leaves the required role out (the
  roles are the installation's).
- **IPsec** (`fwconfig/ipsec.go`, `render/ipsec.go`, `internal/agent/ipsec.go`,
  `internal/agent/vici.go`, `builder/ipsec.go`, VPN → IPsec; design
  `dev/design-ipsec.md`): route-based only. An interface of kind `ipsec` is an
  xfrm device (`netstate.go`) on its `Underlay`, bound by `IfID` (the builder's: the
  interface's entry id, so one tunnel's change never recreates another's device)
  to its connection in the instance's `swanctl.conf`, which carries the same
  `if_id`: only what is routed to the device is encrypted. Its settings are `vpn
  ipsec <interface>` (`px:same-row-as`, `ipsec_*` columns; the peer's CA is a firewall
  certificate authority by name, copied into the document as `CACert`). charon is
  `charon-systemd` (no pid file) under `portitor-strongswan@<instance>` for every
  instance, the default one's too (`Units.StrongSwan`; the distribution's
  `strongswan.service` masked), with the instance's `strongswan.conf` (routes and
  virtual addresses off: the agent's) and `swanctl.conf` (a `Secret` file: the
  pre-shared keys), loaded by `swanctl --load-all` over the VICI socket
  (`InstanceFiles.StrongSwanVICI`); a changed `strongswan.conf` restarts it, the SAs of
  a tunnel taken out are ended (`endStaleIPsec`). Auto rules "ipsec <name>": UDP 500
  and 4500 and ESP on the underlay, from and to the peer when it is an address. The
  status is `GET /v1/ipsec` from VICI `list-sas` (`agentapi.IPsecResponse`), the
  state's `ipsec` list. The certificates' keys are linked by the agent into
  swanctl's `private/` beside `swanctl.conf` (`linkIPsecKeys`; swanctl's `secrets`
  can't name a key file), and every commit loads with `--load-all --clear` (`--clear` drops the old certificate); a certificate renewed outside a commit is loaded the same way within a minute (`ipsecCertLoop`). On an HA takeover the tunnels that start always are set up at once (`ipsecTakeover`). The tunnel's action `reset` ends its SAs, or a user's (`POST /v1/ipsec/reset`, `Agent.ResetIPsec`, on the firewall and its secondary). Remote access
  (`IPsec.Mode` `remote-access`, `IPsecServer`; one per instance): the clients get the
  rest of the interface's prefixes (`IPsecPool`: the interface's address is the
  first), so the connected route reaches them. Password logins are EAP-GTC, or EAP-TTLS with PAP inside
  (`radius/ttls.go`: `crypto/tls` over the EAP fragments, TLS 1.2, the tunnel's
  certificate, the inner user the outer identity), which
  charon's eap-radius passes to the agent's RADIUS server (`internal/radius`, from
  factum2; `internal/agent/ipsecradius.go`: a UDP socket on 127.0.0.1:18129 in the
  instance's namespace, the secret `<state_dir>/ipsec-radius.secret` rendered from
  `Options.IPsecRADIUS`, so `strongswan.conf` is then a `Secret` file), checked by
  `vpnAuth.login` (shared with OpenVPN; the TOTP code is the password's last six
  digits); a retransmit is answered from a cache, never checked again. Certificate
  logins: one connection per allowed user (`<iface>-cert<n>`, `id "<user>"`,
  `IPsecServer.CertUsers`), so charon refuses anyone else; certificates are made by
  the tunnel's GUI action `user-certificate` (PKCS#12, or a `.sswan` or Apple profile with it; the user's name a subjectAltName and the client's identity; global admins), and password logins' client profiles by its GUI action `client-profile` (`web/ipsecprofile.go`: Windows PowerShell, `.sswan`, Apple `.mobileconfig` with MS-CHAPv2 only; the server's identity and private CA from the agent's `GET /v1/ipsec/<instance>/<interface>/ca`). A commit ends
  the sessions of users no longer allowed (`endStaleIPsec`, `ipsecSAAllowed`).
  EAP-MSCHAPv2 (`IPsecServer.MSCHAPv2`, for directory users; local users get GTC
  first, a Nak picks the other) is checked at an AD domain controller over NETLOGON
  by the directory server's computer account (`LDAPServer.MachineAccount`,
  `ldapauth.VerifyMSCHAPv2`, `MSV1_0_ALLOW_MSVCHAPV2` set), each check in a process
  of its own (`portitor-agent netlogon-verify`, JSON on stdin: go-msrpc keeps the
  credential process-wide), the role by the user's groups (`ldapauth.Lookup`); the
  Access-Accept carries the MPPE keys (RFC 3079/2548) that are IKEv2's MSK.
- **Directory** (`web/directory.go`, `internal/ldapauth`, Admin → Directory, from
  factum2): the users, roles and the OpenLDAP/AD servers (the global list `ldap-server`
  of the tree, in its order; `directoryServers()`, a `treeResource` committed on
  write; global
  admins alone read it, `adminLists`). Every login takes `authenticateUser`'s path: a local user's
  bcrypt hash; a directory user's (`password_hash` `models.LDAPPassword`,
  `users.ldap_server`) at the servers; an unknown user at the servers, then copied in
  with the global role `none`. `ldap_role_mappings` (group DN → role, level) give the
  mapped roles' memberships, synced at each login (`syncDirectoryRoles`; roles no
  group maps to are left alone). The agent checks OpenVPN logins the same way from
  `Document.Directory` (only with an OpenVPN server; bind passwords redacted in
  history) and keeps the unknown users it let in, which `runDirectorySync` copies in
  every 30 s (not on a replica). Servers are reached from the host. Directory routes
  are global-admin-only (`globalOnly` in `routePolicy`).
- **6in4 tunnels** (`fwconfig/tunnel.go`, Network → Interfaces, kind 6in4): interfaces of kind
  `6in4` (a `sit` device, `remote`/`local any`, recreated when either changes), with
  auto rules for IP protocol 41 from and to the server (input and output). With a
  Hurricane Electric account (`TunnelBroker`; the update key is a secret) the
  agent sends the endpoint when the instance's IPv4 source
  towards the server changes and daily, answering pings to that address for 45 s
  around it (`render.TunnelBrokerPingSet`, a timeout set: HE's pinger is unknown). Loading `sit` adds `sit0` to every
  namespace; the stale-device cleanup skips such fallback devices
  (`fallbackDevice`).
- **VXLAN and EVPN** (`fwconfig/vxlan.go`, Network → Interfaces, kind vxlan): a
  `vxlan` device per interface (VNI, local VTEP address, underlay `Device`, UDP
  port; recreated when one changes), with auto rules for its UDP port from and to
  `Remotes` (any, when empty) on the underlay. Without EVPN the device learns and
  the agent keeps one all-zero FDB entry per remote (`planVXLAN`). With EVPN
  (`BGP.EVPN`: `advertise-all-vni`; peers activate `l2vpn evpn` per
  `BGPPeer.EVPN`) each VXLAN needs a local address and a bridge, the device and its
  bridge port don't learn, the port has `neigh_suppress`, and the FDB is zebra's;
  `Remotes` then only filter the sources. A VRF's L3VNI (`VRF.EVPN`,
  `fwconfig/l3vni.go`, L3VPN with type 5 routes) is a vxlan device `l3vx-<vni>` in a
  bridge `l3br-<vni>` in the VRF, both made by `Document.Expand`
  (`addL3VNIDevices`; interface names may not start with those prefixes), so the
  agent and the auto rules treat them like any VXLAN; frr.conf gets `vrf <name>` /
  `vni <n>` and the VRF's `router bgp` the L2VPN EVPN family (`advertise ipv4
  unicast`, rd, route targets), rendered from the main table's AS (`l3vniBGP`,
  connected and static) when the VRF runs no BGP of its own. It needs the main
  table's EVPN; its underlay follows a rename and is refused on delete.
- **VRFs** (`fwconfig/vrf.go`, Routing → VRF) are per instance
  (`vrfs`: name, `route_table`, unique in the instance; the namespace makes them
  per instance), not interfaces: an interface is in one by name
  (`interfaces.vrf`, `Interface.VRF`, "" is main; a rename rewrites it, a VRF in
  use can't be deleted), a route by id (`routes.vrf_id`, `Route.VRF`). A VRF's
  name is its device's, so it may not be an interface's, link end's or zone's.
  `Document.Expand` makes each VRF a device (`KindVRF`, its interfaces as
  `Members`, `VRFTable`), which the agent creates and enslaves to as a bridge's
  (a bridge's member can't be in a VRF). A route goes in the table of its VRF or
  of its interface's (`Instance.RouteTable`), and so does a DHCP default route;
  the agent plans the proto 99 routes of main and each VRF table. In input and
  forward an interface in a VRF has the VRF device as `iifname`, so the renderer
  matches it by `meta sdifname` (`iifMatches`; a mixed list becomes two rules);
  NAT keeps `iifname` (prerouting's first pass). In output, what a socket in a
  VRF sends passes first with the VRF device as `oifname`, untracked (accepted),
  then with its interface. Each VRF has a conntrack label bit (`Instance.VRFLabel`,
  at most `fwconfig.MaxVRFs`) the ruleset sets on its new connections
  (`writeVRFLabels`), by which the agent tells a connection's VRF.
  The firewall's services stay in the default VRF: with a VRF the agent sets
  `tcp_l3mdev_accept`/`udp_l3mdev_accept` and `ip_nonlocal_bind`, and a rule
  `from <address> iif lo lookup <table>` (proto 99, `agent.VRFSourcePref`) per
  address of a VRF's interfaces (`internal/agent/vrf.go`; the DHCP client keeps
  its own), so UDP answers go back through the VRF.
  Each VRF may run its own BGP, OSPF and IS-IS (`VRF.BGP`/`OSPF`/`OSPF6`/`ISIS`;
  the instance's are the main table's; `Instance.Routings` lists both): rows with
  a `vrf_id`, which never changes, unique per VRF; OSPF and IS-IS interfaces belong
  to their interface's VRF's routing, and a BGP neighbour's interfaces, peer group
  and a NET interface must be in its VRF (`routingVRF` in validation). The renderer
  writes `router ... vrf <name>` and a `vrf` block for staticd's BFD routes; the
  agent asks vtysh with `vrf <name>` (`inVRF`), so the status answers carry a
  `vrf`. A VRF has its own IPAM, the lists `vrf/ipam-prefix` and
  `vrf/ipam-address` (the same tables, parent column `vrf_id`; their rows have no
  `instance_id`, `prefixPlace`): the IPAM tree (a root per VRF, `ipam.Node.Vrf`),
  next free addresses and the builder's DHCP and RA scopes stay within a VRF
  (`ipamIn`), and a prefix is served in one place per instance (one DHCP server,
  leases by address; `servedElsewhere`).
  EVPN's sessions are the main table's (a VRF joins with its L3VNI), and 464XLAT is not allowed in a VRF.
- **Policy routes** (`fwconfig/policyroute.go`, `render/policyroute.go`,
  `internal/agent/policyroute.go`, Routing → Policy) are per instance
  (`policy_routes`, ordered by `position`, the first match decides): a forward
  rule's match (interface and zone names, addresses and IP lists, services; kept
  by the leafrefs and confcheck) and a
  gateway (address or host, one per IP version) and/or interface (by id, removed
  with it); neither is an exception that keeps the main table. The ruleset's
  `prerouting_policy` chain (priority mangle + 1, after NAT64's, leaving marked
  packets alone) sets `fwconfig.PolicyRouteMark(i)`; the agent keeps `fwmark
  <mark> lookup <table>` and the default route in table `PolicyRouteTable(i)`
  (pref = table, proto 99) per IP version it routes, and a missing route falls
  through to main, as does one whose device lost its carrier: the agent sets
  `ignore_routes_with_linkdown` on `Instance.PolicyRouteDevices`. The forward chain clears the mark before the shapers' `meta
  mark 0` test (`writePolicyRouteUnmark`). They are the main table's: no
  interface in a VRF.
- **NIC names** (`fwconfig/nicname.go`, `render/nicnames.go`, `internal/agent/nicnames.go`,
  `web/nicrename.go`; design `dev/design-nic-names.md`): a physical NIC's name is kept
  by the agent in `nic-names.json`, by MAC address (the permanent one, `permaddr`: a
  cluster sets a shared address), and given at boot by udev from a `.link` file
  (rendered through `Options.NICNames`, so the integrity check covers them; a changed
  one runs `update-initramfs -u`). The firewall's `rename-nic` action has each host's
  agent record the names the NIC may have (`POST /v1/nics/rename`, `AllowNICName`: the
  new one and the one before) and renames the interface in the candidate; at every
  apply the agent makes the name the document uses the NIC's (`FollowNICNames`) and
  renames the NIC to it before anything else (`planNICRenames`: link down, rename,
  up), so a commit renames it and a rollback renames it back. The store's `Guard`
  (`nicGuard`) refuses an edit that renames a physical interface named after a known
  NIC; the GUI's interface form runs the action instead. `portitor-agent nic-name`
  names a NIC for `portitor-setup` at install. A name may not look like a kernel name
  (`fwconfig.CheckNICName`), on a rename only: older names stay valid.
- **Dual stack:** rule and NAT address lists may mix IPv4 and IPv6;
  `fwconfig.MatchFamilies` decides which versions a rule is rendered for, and
  validation uses the same function.
- **Schema changes:** the configuration's are the YANG modules' (and the model's
  field, with its `px:` mapping; `confview`'s `TestEveryFieldMapped` fails until a
  field has its leaf and a leaf its field). A new leaf needs nothing more: an absent
  leaf takes its default. Renaming or removing one breaks reading the candidate, the kept
  commits, backups, bundles and replica copies, which have it: since production
  (1.0.0) such a change needs a migration on read (`datastore.Migrate`, as
  `hostToRoot` and `haToCluster`), old CLI/API paths kept or translated for a release
  where users need the time, and a test. A node moved below containers carries `px:moved-from "<old name>"`
  (its name before as a child of its entry or the top level): `schema.Node.Moved`
  gives the moves one table, which drives the migration of stored trees
  (`moveObject`, last of `datastore.Migrate`) and the kept ids (`MoveIDPaths`); a
  regrouping that is no move is its own migration
  (`routingGroups`). `sqlmap` maps a container's leaves onto its entry's row, and
  maps by `px:fixed`, `px:inherit`, `px:from-parent`, `px:from-parent-ref`,
  `px:parent-table`, `px:parent-via` and `px:same-row-as` (see
  `portitor-extensions.yang`) what the tree groups otherwise than the rows; those
  tables are written through the tree, not by `sqlmap.Adder` (`writable`). A renamed node carries `px:was "<old name>"`: `schema.Node.Renamed`
  finds it, so stored trees (`datastore.Migrate`) and the agent's state fields
  (`fillObject`) take the old name. The CLI, the API and NETCONF take this release's
  names alone (the old ones, with a warning, for one release: 1.1.0's were dropped
  at 1.2.0); keep its `px:column` so the model's field stays, and rename its keys in
  `internal/snmp/mib/oids.json` so the SNMP numbers stay.
  What is not configuration is in files (`internal/records`): a new kind of
  runtime state or history is a field or a file there (with its place in the
  copies, `copyFiles` and `ExportState`), never a database. There is no database
  since 1.1.0; 1.0.0 moved what the database held into files and wrote
  `layout.json` (`layoutVersion`), which a change of the data directory's layout
  raises, with a reader of the old layout for one release.
- **Roles:** a user is `admin`, `viewer`, `audit` or `none` (`models.RoleAdmin`/`RoleViewer`/
  `RoleAudit`/`RoleNone`): global access. An auditor reads what a viewer reads and the
  admin-only reads (`globalOnly` routes, the `aaa` tree: `access.readsAdmin`), never
  `adminOnly` (the console), writes nothing, and their roles' grants are ignored. Users, roles (members, grants) and the directory's mappings are global lists of the tree (`web/accessstore.go`: `treeRecords` answers `records.Store`'s users, roles and directory from what runs, and writes what runs and the candidate together; `confcheck.checkAccess` keeps an admin with a local password). A user's runtime values (token version, TOTP step, a setup in progress, used recovery codes) are `sessions.json` (`records.Sessions`), not the tree. Roles grant
  instances, by name, at a level (admin/viewer); each instance but the default has its
  own role (`role.instance`), made when the candidate gets the instance and renamed
  with it (`followInstanceRoles`, in the candidate and what runs together), and removed with its grants at the commit that leaves the instance out
  (`dropInstanceRoles`). `accessOf` (`web/access.go`) merges
  them; `requireRole` (`web/auth.go`) denies by default, by the one table
  `routePolicy` (`web/authz.go`, keyed by route pattern): everyone but a global admin
  gets GET routes except the `globalOnly` ones (and the `readsEverything` ones for `none`),
  and only the `anyUser` writes, plus the `instanceAdmin` ones for an instance admin, whose
  handlers must check the instance (`allowInstance`); `TestRoutePolicy` fails on an entry
  that names no route. On `/api/config` access is by
  path (`treeAccess`): an instance admin writes their virtual firewalls' subtrees,
  everyone reads the shared lists, global admins write those. A `treeResource` (`web/treeresource.go`) with
  a `scope` filters its lists per instance; one without is shared. A new route is global-admin-only for writes
  automatically; a new GET of instance data must filter it, and one that hands out
  secrets must check the instance or be `globalOnly` in `routePolicy`. `TestViewerRole` sweeps
  every route, `TestTenancy` the instance checks. An instance admin's deploy merges
  their instances from the candidate into the live deployment's document
  (`web/tenancy.go`, `deployed/<commit>-<firewall id>.json`); only a full deploy keeps a snapshot
  for Revert.
- **Data directory:** portitor-config refuses to run as root against a data
  directory owned by another user (`CheckDataDir`); root would leave root-owned files.
  Scripts run it as the service user (`runuser -u portitor --`); run as root against such a directory it runs itself again as the owner (`runAsOwner`, before `CheckDataDir`).
- **Events and alarms** (`internal/events`, `internal/agent/events.go`; design
  `dev/design-notifications.md`): whatever happens that a person should see is an
  event of a registered kind, raised through the agent's `events` store (`Event`,
  `Raise`, `Clear`), never a journal line or log message of its own. History is the
  journal; the open alarms are `alarms.json`, the state, since the journal may rotate
  a raise away. A kind's mode (none, clear, ack, ack-and-clear) decides when an
  alarm closes; a clear of an alarm not open records nothing, so a condition
  checked on a timer can clear on every check. A new kind is appended to
  `events.Kinds` and the YANG typedef `event-kind` (`TestEventKinds`).
  portitor-config's own events go through its agent (`web/events.go`,
  `Server.event`), never a journal of its own. The overrides are the global
  admins' `notifications event` list, built into `Document.Events`. The API
  (`web/notifications.go`): `/api/alarms` (every firewall's), `/api/events`
  (one firewall's, by journal cursor), `/api/alarms/ack` and `/clear` (an
  instance admin's for their VFs), `/api/events/gui-error` (the GUI's error
  toasts, `gui.error`); a tenant sees their VFs' events alone, none of the
  firewall's (instance ""). The state's `system alarms` and the firewall's
  `acknowledge-alarm`/`clear-alarm` actions are the same. GUI: Notifications
  (`AlarmsPage`, `EventsPage`, `LogsPage`: the log panel `embedded`,
  `NotificationSettingsPage`), the top bar's bell (`stores/alarms.js`), the
  log panel's Events tab. journald is made persistent by install.py
  (`install_journald`, `deploy/journald/`).
  Sending (phase 2): `internal/notify` (rules' routing, messages,
  `SendMail` over net/smtp, the `Dispatcher` batching a target's events for
  `BatchWait` and retrying up to `RetryMax`), fed by `web/notify.go`
  (`runNotify`: each firewall's journal from its cursor, records'
  `NotifyCursors` in `notify.json`, not in copies; the running tree's
  `notifications mail-server`, `target`, `rule`; never on a replica; a
  failing target is `notify.failed`, never sent to itself). A new kind of
  target is a container in `target` and a case in `notify.Send`.
- **File integrity** (`internal/agent/integrity.go`, `web/integrity.go`; design
  `dev/design-integrity.md`): every file the agent writes through `writeFile` is
  recorded by checksum and mode (`<state_dir>/integrity-rendered.json`) and
  checked against that, never against a fresh render, so a new release that
  renders differently raises nothing. A rendered file written outside
  `writeFile` would be reported as changed; a file a daemon rewrites itself
  must not be in the `Bundle`. Findings are alarms of the Notification Center (`integrity.changed`, by path;
  `Agent.integrityEvent`, see Events); nothing is written back but by the firewall's
  `reapply` action or a commit. The package checks (`integrity_pkg.go`, every
  `integrity-package-hours`): `dpkg --verify` (the rendered files left out),
  Portitor's own files (`portitorGlobs`) and `dpkg-query -W`, against
  `<state_dir>/integrity-baseline.json`, taken at the first check and at an
  update's end (install.py's `portitor request integrity update-begin`/`update-end`,
  `localWrites`; the agent's Debian upgrade job ending), the quick parts checked at
  its begin (`preUpdateCheck`) so a change from before stays one; a packaged change can be
  accepted (the firewall's `acknowledge` action). The watch (`integrity_watch.go`):
  fanotify, a filesystem mark per filesystem of `watchRoots`, events by directory
  handle and name (`parseFanotify`, pure), classified against the rendered files,
  dpkg's `.list` files and Portitor's globs, start the check of what they touched
  `watchDebounce` later (a packaged file: `dpkg --verify <package>` alone); the
  periodic checks are its safety net (a lost-events overflow runs them now). A
  file install.py installs
  outside those globs, or a package it installs outside an update, is a finding.
- **Hardening** (`deploy/hardening/`, install.py's `install_hardening`; decisions in
  `dev/design-integrity.md`, "Hardening decisions"; user guide `docs/hardening.md`):
  sysctls, an sshd drop-in (post-quantum key exchange only) and blocked modules,
  applied on every install and update. A change to them changes
  `iso/hardening-test.sh` (run by `iso/test.sh` and `test-update.sh`) and the
  guide with it. Network sysctls the agent sets per interface (forwarding, RPF,
  ARP, RAs) never go in the file.
- **Updates from the GUI** (`internal/agent/system.go`): the Debian upgrade and the
  Portitor update run as transient systemd units (`systemd-run`), never as children
  of the agent, because the update restarts the agent. The release tag is checked
  against a regex before it becomes an argument to `install.py`. `install.py
  --list --json` and `--install <tag> --this-host` are the interface between agent and
  installer; keep its fields stable (`--this-host`: the host's own programs alone, never
  the firewalls a manager's host lists).
  An update installs the Debian packages in `install.py`'s `AGENT_PACKAGES` that are
  missing (masking their distribution units first); a release that needs a new
  package adds it there and to `iso/packages.txt` (the ISO installs from its own
  repository, with no network: `iso/build.sh` downloads that list and its
  dependencies, `iso/target.sh` installs them).
  BIND comes from ISC's Debian repository (`bind.debian.net/bind`, key in
  `deploy/apt/isc-bind.asc`): the ISO's preseed adds it (`apt-setup/local0`), an
  update adds it where the release has a suite (`add_bind_repo`).

## GUI design rules

Apply these to every page, `CrudPage` and custom pages alike. `CrudPage` does
them itself (give it a `noun` or `item-name` when the title doesn't make a good
singular); a custom page uses `SearchInput` above each table,
`useConfirm().confirmDelete` for the Yes / No prompt, `inlineField` / `wideModal`
(`utils/form.js`) for its dialog forms and `useFormGuard` for their Cancel and X.

- **Tables:** the Edit button is the first column, so it stays visible when the
  table is wider than the screen. Tables have no Delete button. The Edit button
  is `<UButton icon="i-lucide-pencil" variant="outline" size="sm" />` (with
  `i-lucide-eye` instead when read-only), in every table and data table.
- **Data grid:** a table of entries is `DataGrid.vue` (AG Grid Community, only the
  modules it uses registered, loaded with the first grid): columns resized and
  moved by dragging, sorted by a click on the header (shift-click adds a column),
  filtered per column by the funnel in its header (`GridValueFilter.vue`:
  contains, does not contain, regex, or the column's values picked from a list
  with counts), columns shown or hidden, fitted and reset from the gear menu
  above it (a column with `hide: true` starts hidden), each viewer's layout kept
  in localStorage. `CrudPage` shows one (`grid`, the default;
  `cell-<key>` slots render its cells, `row-actions` follow Edit, `reorder` drags
  rows by a grip, never while sorted or filtered). Every column whose field (same
  key) is text, number, select, switch, MAC or textarea is edited in place
  (double-click) where the field is shown and enabled for the row, unless it has
  `inline: false`, and saved at once through the API's checks; a failed save
  puts the old value back. Lists, tags and addresses are edited in the form.
  Rows are one line: a cell's text that doesn't fit ends in an ellipsis, all of
  it in the cell's tooltip.
- **Compact tables:** rows are dense so many fit on the screen. `UTable`'s cell
  padding is set once in `vite.config.js` (`ui.table.slots`: `th` `px-2 py-1.5`,
  `td` `px-2 py-1`); don't add padding back per table. A plain `<table>` uses
  `py-1` on its cells. `RulesGrid` keeps its own grid styling.
- **Search:** every table (data tables included) has a search field above it that
  filters the rows as you type, with an X (cross) in the field that clears it:
  `SearchInput.vue`, with `useSearch` (`utils/search.js`) for the rows. A row
  matches when its shown text holds every word typed. `CrudPage` has one (give it
  `searchText` for a cell slot that shows more than the column's value); while
  searching, rows can't be dragged. A tree (Hosts & prefixes) shows the matches with
  the folders and prefixes above them, unfolded.
- **Delete** lives in the detail view (Edit → the form). It asks for confirmation
  and names what will be deleted ("Delete interface WAN (ens18)?"), with Yes / No.
- **Forms and dialogs** are wide when the screen allows: each label sits on the
  same row as its value. On a narrow screen they fall back to one column, with the
  label above the value.
- **Page forms** (a form on the page, not in a dialog) put their title and Save
  button in `FormHeader.vue` at the top: it stays visible (sticky) while the form
  scrolls under it. A Save button outside the form names it (`form="..."`).
- **Lists of entries** with several fields (a prefix list's entries, BGP networks)
  are edited in place in the form with `EntriesEditor.vue`, one row per entry with
  a remove button (and up/down where order decides); route map entries, which
  have many fields, with `RouteMapEntries.vue`: Edit opens an entry's own dialog,
  which holds its Delete. A select that may name nothing uses `NameSelect.vue`
  (`''` is none), or a `CrudPage` field `nullable` with `text: true`.
- **Lists of values** (addresses, names) are entered as tags with
  `TagsInput.vue` (a `CrudPage` field `type: 'tags'`), never `UInputTags`
  directly: a click on a tag puts it back in the input to edit, and Enter or
  leaving the field returns it to its place.
- **Picking from a known set** (an interface zone's interfaces) uses the dual
  listbox `TransferList.vue` (a `CrudPage` field `type: 'transfer'`): Available
  and Selected, moved with the arrow buttons, a double-click or drag and drop.
- **Dialogs don't close by accident:** every `UModal` has `:dismissible="false"`,
  so a click outside it (or Escape) never closes it; only its buttons and X do. A
  form's Cancel and X go through `useFormGuard` (`composables/useFormGuard.js`),
  which asks "Discard them?" with Yes / No when the form has unsaved changes.
- **Unsaved changes are never lost silently:** every form registers with
  `composables/useFormGuard.js` (`useFormGuard` for a dialog, `usePageForm` or
  `useUnsaved` for a form on the page). Leaving the page (a router guard),
  switching instance and logging out ask the same question first
  (`confirmDiscard`); closing or reloading the tab gets the browser's warning.
- **Automatic refresh:** a view that refreshes itself uses `useAutoRefresh`
  (`composables/useAutoRefresh.js`; `useStatusRefresh` for the deploy store's
  agent status) and shows `AutoRefreshButton.vue` in place of a plain Refresh
  button: its icon turns slowly and its label names the interval
  ("Auto · 10 s"). It stops after an hour ("Auto stopped"); a click refreshes
  at once, and starts another hour when stopped.
- **Help text** is written for a sysadmin: brief, no internals (those go in `dev/`).
  A page shows one short line; the rest goes behind an info button (`InfoTip.vue`, shown on hover or click;
  `CrudPage`'s `info`), with `- ` lines for bullets and `1. ` for steps. A field's
  `hint` over 90 characters is shown behind an info button by `CrudPage` itself.
- **Messages** (errors, warnings, information) are shown as toasts with
  `useToast().add`, never another way: `AppLayout` copies every toast (title
  and description) into the log panel's Agent log tab (`useLogPanel().note`,
  `source=gui`), where it stays and can be copied.
- **Exceptions:** the rules list (`RulesGrid`, on DataGrid's theme, gear menu
  and `GridValueFilter`: a click on the grip opens the rule, the context menu
  deletes, no Edit button; the columns don't sort, as the order is the one the
  rules are evaluated in, and its filters keep the matches' group headings) and the DNS zone records grid (`ZoneRecordsTable`: edited
  in place, no detail view) are exempt from the table rules, and so is the
  packet capture's packet list (`PacketList`: Wireshark's display filter
  takes the search field's place), and so is the Hosts & prefixes tree
  (`ObjectTree`, a Wunderbaum treegrid: a click shows the row's form beside the tree (`FormPane`), the
  context menu adds), and so is the Directory tree (`DirectoryPage`: a click
  shows the item's form beside the tree, `UserForm`, `RoleForm` or a server's,
  with its Save and Delete; no dialog). The rule's form is
  not: it follows the form and delete rules.

## Adding a feature end to end

1. Add fields to `fwconfig` and validate them in `validate.go` (with a test case);
   tag a secret `secret:"true"` so the deployment history masks it.
2. Render them in `internal/render` (with a test; `nft -c` covers syntax).
3. Apply them in `internal/agent` if they need more than a file.
4. The leaves (or list) in `yang/`, typed (`portitor-types.yang`, formats in
   `internal/schema/formats.go`), with their `px:` mapping; that puts them in the API,
   the CLI and NETCONF. Their checks that need more than the type go in
   `internal/confcheck` (normalize on edit, check per list path).
5. The model's field (`models`, the row `confview` decodes the entry into;
   `TestEveryFieldMapped` fails until field and leaf match), and the `builder.Build`
   mapping.
6. A page or fields in `web/frontend`: most pages are a `CrudPage` on `vfApi(list)`
   or `treeApi`, rows with the leaves' names in snake case, entries named by their
   keys (never ids).
7. Something done rather than set (new keys, a download now) is an action: an
   `action` with `px:action` and typed input and output in YANG, its handler
   registered in `web/configactions.go`; the API, the CLI's `tools` and NETCONF run
   it. Only what answers a file is a GUI action.

## Licence

AGPL-3.0-or-later. Every new file starts with the same two SPDX lines as the
existing ones, in its comment syntax, above any `//go:build` line and below any
shebang. Files that cannot hold a comment go in `REUSE.toml`. Commits carry a DCO
`Signed-off-by:` line (`git commit -s`); see [CONTRIBUTING.md](CONTRIBUTING.md).
Committing directly to `main` is fine; no feature branch is needed.

**Never commit on your own.** Leave changes uncommitted so the maintainer can test
them first; commit only when asked to, each time: a yes covers that change
alone. Push only when asked.

## Gotchas

- Echo v5 handlers are `func(c *echo.Context) error`. Parse path ids with
  `echo.PathParam[uint]`.
- named keeps its files in `paths.bind_cache_dir` (its working directory) and
  `bind_run_dir`, each virtual firewall's unit mounting `<dir>/<instance>` over them;
  its zone files are in `<bind_zones_dir>/<instance>` (`InstanceFiles.BindZones`) at
  the same path on the host and for named, because dnsmgr2 writes their paths into
  `named.conf.dnsmgr2` on the host (a tmpfs hides the other instances').
  `install.py` moves older files in (`move_bind_dirs`).
- **The default instance is the host, laid out like one.** It is the configuration
  tree's top level (see Configuration tree), the agent's document's instance with
  `Default`. Its files are in the
  distribution's standard places (`/etc/nftables.d/portitor.nft`, `/etc/wireguard`,
  `/etc/bind/named.conf`, named's own directories without a
  subdirectory) and run by the distribution's units (`named`, `frr`, ...;
  `units.default_*`), which the agent unmasks when it uses them. The DHCP server
  (with the RAs) is the exception: Portitor's own, it runs under
  `portitor-dhcpd@<name>` for every instance. Every path comes from `render.Paths.Files(instance)` and
  every unit from `render.Units`; never build them from `InstanceEtc`. Rendered
  files start with "Generated by portitor-agent" (`render.Generated`): a file of
  someone else's that one replaces is kept as `<file>.portitor-orig`, a
  distribution unit is stopped only while it runs from our file, and only our
  stale WireGuard configs are removed from `/etc/wireguard`. A default instance
  from before this layout is moved on apply (`Agent.moveDefaultInstance`). The
  GUI doesn't list it under Virtual firewalls; it is the first instance (the
  `instances` store's `hostName`), and it can't be deleted.
- dnsmgr2 does DNS only. The DHCP server's config (`render/dhcpd.go`, reservations
  from A/AAAA records with a MAC included, and the RAs) is rendered directly: the DHCP
  subnets of one IP version on an interface are served together, so clients get
  addresses from all of them, each with the interface's address in it as its server
  id.
- DNS templates (SOA templates, DNSSEC policies, zone templates) belong to an
  instance, or to the firewall: the top-level lists of the same names, read by all,
  written by global admins, whose rows share the instance lists' tables
  (`instance_id` 0; `sqlmap` maps two lists onto one table, ids unique per table).
  An instance's references are unions of leafrefs to its own list and the top-level
  one; the firewall's template takes the firewall's SOA and policy only. Names of an
  instance's may not be the firewall's (`checkDNSScope` in
  `internal/confcheck/services.go`), since the builder copies into each instance only
  the ones its zones use, and zones refer to them by name. A zone without a template gets the built-in
  localhost SOA/NS. dnsmgr2 writes only `dnssec-policy "<name>"`; the policy body
  is rendered into `named.conf`.
- Debian/Ubuntu confine named and chronyd (and `wg`) with AppArmor: a path outside the
  profile fails as "permission denied" despite the file mode, even as root.
  `install.py` adds `deploy/apparmor/<profile>` to `/etc/apparmor.d/local/<profile>`;
  a new path named or chronyd reads or writes must be added there.
- `portitor-agent netns-exec` reads `<state_dir>/instances/<name>/netns`, written on
  apply; the per-instance systemd units start through it. It enters the namespace itself and
  drops CAP_SYS_ADMIN and the like (`droppedCaps`) before the exec, so a daemon
  can't setns into another instance. FRR is the exception
  (`netns-exec --keep-sys-admin`, `portitor-frr@.service`): zebra and bgpd refuse to
  start without CAP_SYS_ADMIN; they run as the frr user from the validated
  frr.conf. FRR forks, so its unit has no `PrivatePIDs`; it runs with the instance
  as FRR's pathspace (`/etc/frr/<instance>`, `vtysh -N <instance>`). The units are sandboxed per instance
  (multitenancy): they see only their own `etc`/`state` instance directories
  (`TemporaryFileSystem` + `Bind*Paths`), the rest read-only, with private
  /tmp, IPC and PID namespaces. A new path a daemon writes goes in its unit's
  `ReadWritePaths`; `ExecReload` needs the `+` prefix, as `PrivatePIDs` gives
  each `Exec*` line its own PID namespace.
- The packet capture page runs Wiregasm (Wireshark in WebAssembly) in a worker,
  `workers/capture.worker.js`, which fetches the capture stream itself and
  dissects the whole file again as it grows (Wiregasm has no incremental
  API), up to the last complete pcap record. Wiregasm (GPL-2.0-or-later, so it
  combines with the AGPL) is the npm package `@goodtools/wiregasm`, copied
  unchanged by the Vite build into `web/static/wiregasm/<version>/`, its LICENSE and a
  SOURCE note in `wiregasm/` (`vite.config.js`), so it is embedded like the rest of the
  frontend and served at `/wiregasm/<version>/`, which browsers keep like the hashed
  `/assets/` (`cacheControl` in `web/server.go`); the Vite dev server serves
  `node_modules`' copy there.
  Its wrapper class (camelCase API) is not used: the worker calls the Emscripten
  module's bindings directly. The worker script alone
  gets a CSP with `unsafe-eval` and `wasm-unsafe-eval` (`captureWorkerCSP`).
- `pkill -f portitor-manager` also matches a shell whose command line contains that text;
  anchor the pattern (`pkill -f '^./build/portitor-manager'`).
