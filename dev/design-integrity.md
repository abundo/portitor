<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Design: hardening and file integrity

Status: decisions D1-D6 made 2026-12-04 (see "Decisions" at the end). Phase 1
(rendered files) built 2026-12-04 and tested on the lab's cluster; phase 2
(packages, Portitor's files, acknowledge, the update hold) built 2026-12-04
and tested on the lab's cluster: see "As built", which overrides the sections before it where they
differ. Phase 3 (hardening) built 2026-12-04 and tested on the lab's cluster: see
"Hardening decisions". Phase 4 not built.

## Goal

1. A firewall is hardened from the moment it is installed, and stays hardened
   after updates. Admins don't have to do anything for this.
2. When a file that shouldn't change does change, admins are told: what changed,
   once, and with enough detail to act on.
3. **Few false warnings.** An admin who gets an alert for every routine change
   stops reading alerts. Every alert must mean "something changed that Portitor
   didn't expect". Each check below has an exact expected state, and anything
   that is only "still different" is shown as state, not sent again as an alert.

Not goals: protecting against an attacker who already has root (see "Limits"),
and compliance reporting (see Part 1, step 4).

## Why not run SCAP or AIDE on a schedule

- **OpenSCAP** checks against a published benchmark for a general-purpose server,
  and very little of that benchmark is about what makes a firewall appliance safe
  (it covers partition layout, password ageing, desktop settings, auditd rules
  for workstations). A scheduled scan reports the same failures every time. Its
  rules check files, not the running system, and its tailoring file is XCCDF XML
  that each new content release can break. The ISO is Debian 13 (trixie), whose
  ComplianceAsCode content is newer and less complete than Debian 12's *(verify)*.
- **Lynis** gives suggestions and a score, not pass/fail, so it can't gate CI.
- **AIDE / Tripwire** compare against a snapshot and don't know which changes are
  expected. The agent rewrites configuration files on every commit, and apt
  rewrites files on every upgrade, so every commit and upgrade becomes an alert.
  Portitor already knows what most files should contain, so it can do better
  (Part 2).

Both scanners are used once, to choose the rules (Part 1). Neither ships on the
firewall nor runs in CI.

## Part 1: hardening built into the install

1. **Choose the rules.** In the lab, run Lynis and OpenSCAP once each against a
   fresh ISO install: OpenSCAP with the Debian 13 ANSSI-BP-028 *intermediary*
   profile if that content is usable, otherwise Debian 12's. Go through every
   finding and record each one as kept or not, with a one-line reason, in this
   doc (a table under "Decisions").
2. **Apply the kept rules** in `iso/target.sh` (new installs) and `install.py`
   (updates, so existing firewalls get them too). Likely candidates, to be
   confirmed by step 1:
   - sysctls in `/etc/sysctl.d/90-portitor-hardening.conf`:
     `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`,
     `kernel.unprivileged_bpf_disabled=1`, `kernel.yama.ptrace_scope=1`,
     `fs.protected_hardlinks/symlinks/fifos/regular`, `fs.suid_dumpable=0`.
     These must not conflict with sysctls the agent sets per namespace (see
     `vrf.go`, NAT64); the agent's are network sysctls, these are kernel ones.
   - sshd in a drop-in (`/etc/ssh/sshd_config.d/90-portitor.conf`), see
     "SSH settings" below.
   - `/tmp` and `/var/tmp` mounted with `nodev,nosuid` (`noexec` only if nothing
     we run executes from them).
   - Packages and services a firewall doesn't need are removed or masked.
   - AppArmor enforcing for named and chronyd, as today.
   - core dumps off (`systemd-coredump` storage none).
3. **Test them ourselves.** A script `iso/hardening-test.sh`, run by
   `iso/test.sh` (and `test-update.sh`, for the update path), checks exactly
   the kept rules against the running system, not the files: `sysctl -n` for
   each value, `sshd -T` for the effective SSH settings, `findmnt` options,
   `systemctl is-enabled` of the masked units, `aa-status` for the profiles in
   enforce mode, `coredumpctl` storage. It passes or fails, reports nothing we
   didn't choose, and changes only when our hardening changes. A regression
   breaks CI instead of raising a warning on firewalls.
4. If a customer needs a formal compliance report later, OpenSCAP can be added
   back for that, with a tailoring file; it is not needed for the hardening.

### SSH settings

Background (2026-12): no public evidence that RSA-2048 is broken, but the NSA's
advisory asks for RSA-3072 or P-384 as the base for new keys, NIST's draft
deprecates RSA-2048 after 2030, and the risk that matters for SSH today is
"harvest now, decrypt later": traffic recorded now, decrypted by a future quantum
computer. That threat is to the **key exchange**; host and user keys
(signatures) only matter for a live attack, and OpenSSH has no post-quantum
signatures yet.

Debian 13 ships OpenSSH 10.0, whose default key exchange is already
`mlkem768x25519-sha256` (ML-KEM hybrid with X25519, RFC 10042). Portitor's
own SSH (Go `x/crypto/ssh` v0.57: portitor-manager's client, portitor-config's
CLI/NETCONF server) supports it too.

```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp384
PubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp384,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256
RequiredRSASize 3072
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
MaxAuthTries 4
LoginGraceTime 30
```

- **Post-quantum key exchange only.** No classical fallback
  (`curve25519-sha256`): a client that can't do ML-KEM or sntrup761
  (OpenSSH before 9.0, PuTTY before 0.78 *(verify)*, older libraries) can't
  connect. That is the point; a firewall's admins can update their client.
- **Host keys**: ed25519 (and P-384 for clients that need ECDSA). The RSA and
  P-256 host keys are removed (`HostKey` lines and the files). This changes the
  host key a client may have pinned: an update must not swap the key
  portitor-manager pinned (`SSHHostKey`). Debian generates ed25519 too, so a
  pin of the ed25519 key stays; one of the RSA key needs a note in the
  CHANGELOG.
- **User keys**: RSA only at 3072 bits or more.
- Portitor's own SSH server (`internal/cli/ssh.go`, `ssh_listen`) gets the same
  key exchanges and ciphers in its `ssh.ServerConfig`, so the CLI and NETCONF
  match the system's sshd.
- **Logins**: portitor-manager adds a firewall with a password or a key
  (`web/portalssh.go`). Root password login is turned off only if that path
  doesn't use root; check before building *(verify)*.
- The settings are tested by `hardening-test.sh` from `sshd -T`, and by an
  `ssh -o KexAlgorithms=curve25519-sha256` that must fail.

Docs: `docs/` gets a short "Hardening" section listing what is applied, for
auditors. No implementation details there.

## Part 2: integrity checks in the agent

The agent owns the system, so it owns the checks. It runs them through
`agent.Runner` and reports in three ways: the state tree, the journal, and the
GUI.

### What is checked, and what it is compared with

| Class | Files | Expected state from | Expected false positives |
|---|---|---|---|
| **Rendered** | every file in the live `render.Bundle` (nft rulesets, named.conf, frr.conf, dhcpd.json, swanctl.conf, unit drop-ins, …) | the files' checksums as the last apply wrote them, saved by the apply (D5), not a fresh render: a new release may render a file differently, and would otherwise report drift on every firewall after every update. | none: a difference is drift, or a bug in the renderer's purity, which we want to know about too |
| **Packaged** | files installed by Debian packages | `dpkg --verify` (the md5sums each package ships) | conffiles an admin edited on purpose. Acknowledged once, then quiet until the file changes again. |
| **Portitor** | Portitor's binaries, units and `/usr/lib/portitor` | `checksums.txt` of the release, written by `install.py` to `/var/lib/portitor/release-checksums` at install | none |

Volatile files are not checked: IP list elements, RPZ zone files, the IDS
ruleset, leases, the agent's `state_dir`, and the data directory. They change
by design. The files the agent replaced and kept as `<file>.portitor-orig` are
not checked either.

Rendered files that are also conffiles of a package (e.g. `/etc/bind/named.conf`)
are checked as **Rendered** only. `dpkg --verify` would always report them, so
the agent drops them from its output (the bundle lists their paths).

### When it runs

- After each apply and rollback, for Rendered only. It's cheap and catches
  anything that went wrong while writing.
- On a timer (D1, configurable: `system integrity rendered-interval`, default
  5 minutes; `system integrity package-interval`, default 6 hours), Packaged
  and Portitor at low CPU and IO priority (`dpkg --verify` reads every
  packaged file).
- After the agent's own update jobs (Debian upgrade, Portitor update)
  finish: a fresh run whose result becomes the new baseline for the files
  the update changed. An upgrade is an expected change and raises no alert.
  A Portitor update also applies the live document again, so the rendered
  files and their saved checksums are the new release's.
- **Updates from the shell** (D6): `install.py` run by hand (`--local`,
  `--source`, a release) is an update as well. Before it replaces anything it
  tells the agent (`POST /v1/integrity/update-begin` over the root socket,
  in `localWrites`), and after its health checks `update-end`; the agent holds
  Portitor and Packages alerts in between and rebaselines at the end, as after
  its own jobs. If the agent doesn't answer (stopped, older release), the
  update goes on and the changes are reported as findings, which is correct.
  `install.py` restoring the previous release (`restore_previous`) ends the
  update the same way.
- **Package changes outside the agent** (D2): `dpkg --verify` can't see an
  upgrade, since the new md5sums come with the package. So the agent keeps the
  installed packages and versions (`dpkg-query -W`) in
  `<state_dir>/integrity-packages.json` and compares them on each run. A
  package installed, removed or changed in version by anything but the agent's
  own update jobs is a finding of class **Packages**, one per run that found
  changes (listing them all), acknowledged like the others. Debian's
  `unattended-upgrades` is not installed on a Portitor firewall; if an admin
  installs it, its upgrades are findings too, which is intended.

### Findings and alerts

A finding is `{class, path, kind, first_seen, detail}`. `kind` is `modified`,
`missing`, `mode` or `owner`. For a Rendered file, `detail` is a unified diff
(secret files redacted, like `Bundle.Redacted`). For the others it is the
expected and actual checksum.

- **An alert is sent once, when a finding appears or its content changes.** A
  finding that stays the same is state, not a new alert. A finding that
  disappears (fixed, re-applied) sends one "resolved" line.
- An alert is one journal line under its own syslog identifier
  (`portitor-integrity`), JSON. rsyslog forwarding (Services → Syslog) takes it
  to the admins' SIEM with no new code.
- On an HA pair each host checks itself. Findings name the host.

### Acknowledging

An admin can accept a Packaged or Portitor finding as intended:
the YANG action `acknowledge` on the finding (input: optional comment; global
admins only). The agent stores the accepted checksum with the user, time and
comment in `<state_dir>/integrity-baseline.json`. The finding becomes
`acknowledged` and raises nothing until the file changes again. Rendered
findings can't be acknowledged, and are never fixed automatically (D4: that
would hide the event): the fix is the action `reapply` (an apply of
the live document, which writes the expected files back), or a commit.

### Where it lives

- `internal/agent/integrity.go`: the scheduler and the three checkers. Planning
  is pure, like the rest of the agent: parsed `dpkg --verify` output, the
  bundle's files and the files read from disk in, findings out; unit tested
  that way.
- `GET /v1/integrity` (wire types in `agentapi`), `POST /v1/integrity/acknowledge`,
  `POST /v1/integrity/reapply`.
- State tree: `system integrity` with a `finding` list, in
  `portitor-state.yang`. That gives the GUI, the CLI (`show`), NETCONF and SNMP
  (new numbers in `oids.json` via `go test ./internal/snmp/mib -update`).
  Global admins only (`globalOnly`): the paths and diffs reveal configuration.
- GUI: an Integrity section on the status page, with a badge on the menu when
  there are unacknowledged findings. The diff opens in a dialog with
  Acknowledge or Re-apply.
- `install.py`: writes the release checksums, and tells the agent when an
  update begins and ends (D6).

This uses the existing layers only (agent, render, state tree, actions) and
needs no new configuration to work. Optional leaves in `system integrity`:
`enabled` (default true) and the two intervals (D1).

## Limits

- Root can change the agent, its baseline or the checksums. Detecting that
  needs measured boot / IMA with a remote verifier, which is out of scope.
  Sending alerts off the box right away (syslog) means a change is reported
  before an attacker can hide it, which covers most real cases.
- `dpkg --verify` trusts the dpkg database on the same disk.
- Files that no package owns and that aren't rendered are seen only in the
  places phase 4 checks; one dropped elsewhere (`/opt`, `/var/tmp`) is not.

## Phases

1. Rendered drift: agent, `/v1/integrity`, state tree, journal alerts,
   `reapply`. Small; the most precise check.
2. Packaged, Portitor and Packages, with `acknowledge` and the post-update
   rebaseline.
3. Hardening in the ISO and `install.py`, with `iso/hardening-test.sh` run
   by `iso/test.sh` and `test-update.sh`.
4. Unowned files in the places where they would run something (built).

## As built (phase 1)

- **Settings, not `system integrity`**: the leaves are Settings'
  `integrity-check` (default true) and `integrity-rendered-minutes` (1-1440,
  default 5), with the other firewall-wide settings. They reach the agent as
  `fwconfig.Document.Integrity`, which the builder leaves out at the defaults,
  so the documents of an unchanged configuration stay the same after the
  update. The package interval comes with phase 2.
- **Agent** (`internal/agent/integrity.go`): `writeFile` records each file it
  writes, or finds already right, by SHA-256 and mode (`integrity.wrote`);
  `writeBundle` forgets the files no longer rendered and saves the set to
  `<state_dir>/integrity-rendered.json` (D5). The content is kept in memory
  only, for the diff; after a restart the start's apply records it again.
  `writeFile` now also puts a wrong mode right when the content is the same,
  so an apply resolves a mode finding. `integrityLoop` ticks every 30 s, checks
  when the interval has passed, and skips a turn while an apply holds the
  agent's lock or a change is pending. The comparison is pure
  (`planIntegrity`); `merge` turns a check into events. A write over a file
  that something else had changed is the event `overwritten`.
- **Alerts**: one journal entry per event, by the journal's native protocol,
  `SYSLOG_IDENTIFIER=portitor-integrity`, priority warning (resolved: notice),
  the message `integrity: <event> <path> <json>` (the diff cut at 4000 bytes).
  Without a journal it goes to the agent's log.
- **API**: `GET /v1/integrity` (`agentapi.IntegrityResponse`: findings, the
  last 100 events), `POST /v1/integrity/reapply` (applies the running document
  again; refused while a change is pending). Not on the local socket yet.
- **portitor-config**: `GET /api/agent/integrity`, every firewall's, is
  `readsEverything`, not global-admin-only: global viewers see the findings
  too (a file with a secret has no diff, only checksums). The state list
  `system integrity` (key firewall and path) and SNMP come from it. The
  firewall's action `reapply` (global admins) asks its agent.
- **GUI**: `IntegrityCard.vue` on the Dashboard, shown only with findings or a
  firewall with the check off; the finding's dialog shows the diff and writes
  the files back. Settings has a *File integrity* card. User guide
  `docs/integrity.md`.
- Not built in phase 1: the acknowledge action (phase 2: rendered findings
  can't be acknowledged anyway), D6's `install.py` notification (only matters
  for the Portitor and Packages classes).

## As built (phase 2)

- **Agent** (`internal/agent/integrity_pkg.go`): the package checks run every
  Settings' `integrity-package-hours` (1-168, default 6; `fwconfig.Integrity.PackageHours`,
  left out of the document at the default) from the same loop, after the
  first apply (the rendered files must be known to leave them out), under
  `ionice -c3 nice -n19`, outside the Runner (read-only, and longer than its
  2 minutes). Parsing and comparing are pure (`parseDpkgVerify`,
  `parseDpkgQuery`, `planPackaged`, `planPortitor`, `planPackages`); `merge`
  now takes the classes a check covered, so one check never resolves
  another's findings.
- **Portitor's files are hashed by the agent**, not from install.py's
  release checksums: the files matching `portitorGlobs` (`/usr/bin/portitor*`,
  `/usr/lib/portitor/*`, `/etc/systemd/system/portitor*`; a symlink by its
  target), against the baseline taken at the last update's end. The release's
  `checksums.txt` covers the archives, not the files, and this needs nothing of
  install.py but D6's calls. A file in those places that no update left is a
  finding too.
- **Baseline** `<state_dir>/integrity-baseline.json`: the packages, Portitor's
  files, the accepted packaged changes (`acks`, with the checksum, user, time
  and comment) and the hold. Taken (`rebaseline`) at the first check (trust on
  first use: the packaged changes found then are accepted as user `update`, so
  a firewall updated to this release raises nothing for what was already
  there), at install.py's `update-end` and when the agent's Debian upgrade job
  has ended since. Only the first check accepts packaged changes: an update
  installs files that match their packages, so a packaged change found after
  one is a finding.
- **Before an update** (`preUpdateCheck`, at `update-begin` and before the
  agent starts its Debian upgrade job): the quick parts alone (`dpkg-query`,
  Portitor's files; a second or so) are compared, so a change made since the
  last check is reported then, and what differed is kept
  (`keep_packages`, `keep_portitor`, in the baseline file: the update restarts
  the agent). The update's end takes everything else as the baseline and keeps
  those entries as they were, so they stay findings until accepted.
  An accepted change that is gone (the file back, or changed again) is
  forgotten, so its next change is reported.
- **D6**: install.py calls `portitor request integrity update-begin` before an
  agent's host is updated and `update-end` after (and after a restore), a
  hidden CLI command over the root socket (`localWrites`). The hold is kept in
  the baseline file (the update restarts the agent), for at most 2 hours. An
  agent before this release doesn't know the command; install.py ignores that.
  The agent's own Debian upgrade job holds the checks while it runs
  (`systemManager.upgradeJob`); its Portitor update runs install.py, which
  calls the two.
- **Acknowledge**: the firewall's action `acknowledge` (input `path`,
  `comment`; global admins), `POST /v1/integrity/acknowledge`. A packaged
  change is kept with its checksum; a portitor or packages finding takes what
  the last check found as the baseline (recorded in the events and the
  journal only). Rendered findings are refused. The accepted changes are the
  state list `system integrity-acknowledged`.
- **The package findings are kept** in the baseline file (`findings`), so a
  restart (every update, a reboot) neither reports them again nor lets an
  update's end accept them as its own change. Found in the lab: without it,
  each restart sent every open finding again.
- **Not built**: the `owner` kind; the package check after each apply (only
  the rendered files matter there).

## As built (watch)

- **Why**: a check every few hours reads every packaged file (1.2 GB on the
  lab's hosts) and finds a change hours late. The agent now watches.
- **fanotify, not inotify** (`internal/agent/integrity_watch.go`): one group,
  `FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME`, a `FAN_MARK_FILESYSTEM` mark on each
  filesystem of `watchRoots` and the rendered files' directories (no watch per
  directory, no limit), for modify, attrib, create, delete and the moves. An
  event names its directory by file handle and the file by name
  (`parseFanotify`, pure); the directory is resolved by `open_by_handle_at` and
  `/proc/self/fd`, cached by handle, and only a directory holding a checked file
  goes on (`interestingDir`).
- **What a change starts** (`classify`, then `watchDebounce`, 2 s, so a burst is
  one check): a rendered file the rendered check (all of them: a few files); a
  packaged file (by dpkg's `.list` files, read at the start and after package
  changes) `dpkg --verify` of its package alone, merged for that package's files
  only (`mergeIn`, `applyPackaged`); Portitor's files or `/var/lib/dpkg/status`
  the quick check. While an update runs, nothing (its end checks). The agent's
  own writes trigger a rendered check that finds them as written.
- **Lost events** (`FAN_Q_OVERFLOW`): everything is checked at once.
- **The safety net**: the check at the agent's start (the package check is due
  then) and the periodic ones, whose default is now 24 hours. Without fanotify
  (EPERM in a container, an old kernel) the checks only poll; the status says so
  (`watching`, `watch_error`).
- **Cost**: every write on a marked filesystem is an event to read (logs,
  leases, the journal); the cached directory lookup makes most of them a map
  lookup (`dirInterest`). Measured on the lab's hosts (2 vCPU): the agent
  uses 0.31 s of CPU a minute idle, 0.52 s with 500 writes a second elsewhere,
  19 s with 58,000 (about 6 µs an event, nearly all reading and parsing). If
  that ever matters, an ignore mark on the busy directories (`FAN_MARK_IGNORE`
  with `FAN_EVENT_ON_CHILD`, kernel 6.0) keeps their events in the kernel.
- **Found in the lab**: `open_by_handle_at` refuses an `O_PATH` mount fd
  (EBADF), so the marked directories are opened read-only; `dpkg --verify`
  of several packages fails as a whole when one was removed meanwhile, so the
  watch verifies one package at a time.

## As built (phase 4)

- **Unowned files** (`integrity_unowned.go`, class `unowned`): regular files
  under `unownedPlaces` and `unownedGlobs` (`/home/*/.ssh`) that are neither
  packaged, rendered nor Portitor's, by SHA-256 in the baseline's `Unowned`.
  New is `added`, different `modified`; a removed file leaves the baseline
  silently (deleting a backdoor is no alarm). Symlinks are skipped (masked
  units). Scanned with the quick check (`takeUnowned`), so the watch finds a
  change in seconds: `classify` sends an event under those places to it, and
  `watchRoots` adds `/usr/local`, `/var/spool`, `/root` and `/home`.
- Taken at the first check and at an update's end like Portitor's files; a
  change from before an update is kept (`KeepUnowned`, `keepAsWas`).
  Acknowledging takes the file as it is into the baseline.

## Hardening decisions

Lynis 3.1.4 (hardening index 62, 255 tests) and OpenSCAP 1.4.2 with
ssg-debian 0.1.76's Debian 12 ANSSI-BP-028 *intermediary* profile ran once on
the lab's .2 (Debian 13, Portitor 1.1.0+, 2026-12-04). The Debian 12 content
rates every rule "notapplicable" on Debian 13, so it ran in a private mount
namespace with `/etc/debian_version` and `os-release` saying 12: 104 fail,
88 pass, 27 not applicable. Each finding, kept or not:

| Finding (tool) | Decision | Why |
|---|---|---|
| kptr_restrict, dmesg_restrict, ptrace_scope, unprivileged_bpf_disabled, bpf_jit_harden, perf_event_paranoid, sysrq, ldisc_autoload, randomize_va_space, mmap_min_addr (both) | kept | root is unaffected; nothing on a firewall needs them open |
| protected_fifos=2 and the other fs.protected_*, suid_dumpable=0 (both) | kept | no cost |
| accept/secure/send redirects off, accept_source_route off, v4 and v6, all and default (both) | kept | a router takes and sends none; VFs' namespaces don't inherit them (kernel defaults there) |
| icmp_ignore_bogus_error_responses, tcp_rfc1337, tcp_syncookies (OpenSCAP) | kept | no cost |
| ip_forward 0, rp_filter, arp_filter/arp_ignore, accept_ra*, autoconf, log_martians (both) | not kept | the agent's, per interface: forwarding is the point, RPF is in nftables, VRRP sets arp_ignore, the WAN may use SLAAC; martians flood the log |
| drop_gratuitous_arp (OpenSCAP) | not kept | breaks a cluster's takeover |
| route_localnet, ip_local_port_range, pid_max, perf limits (OpenSCAP) | not kept | defaults are right (route_localnet is 0) or no gain |
| kernel.modules_disabled (Lynis) | not kept | the agent loads modules on demand (sit, jool, wireguard) |
| panic_on_oops (OpenSCAP) | not kept | a single firewall rebooting on an oops is an outage |
| dccp, rds, tipc (Lynis) | kept | modprobe `install /bin/false`; SCTP stays (rules match it) |
| SSH: Kex, Ciphers, MACs, RequiredRSASize, MaxAuthTries 4, LoginGraceTime, LogLevel VERBOSE, no X11/agent/TCP forwarding (Lynis, D3) | kept | see "SSH settings"; drop-in `90-portitor.conf` |
| SSH root login off (OpenSCAP) | not kept | portitor-manager may log in as root with a key; root by password is already refused (Debian's `prohibit-password`) |
| SSH host keys | changed | RSA no longer offered; ECDSA P-256 kept, not P-384: Go's client prefers it, so it is what portitor-manager pinned |
| /etc/ssh/sshd_config 0600, /etc/sudoers.d 0750 (OpenSCAP) | kept | no cost |
| separate partitions, nodev/noexec /tmp (both) | not kept | the installer's layout; /tmp isn't a separate mount; can't be changed on installed firewalls |
| GRUB password (both) | not kept | console access is physical access |
| PAM pwquality, lockout, password ages, hashing rounds, umask 027 (both) | not kept | console users only; locking out the only admin is worse; yescrypt's default is fine |
| sudo rules (ignore_dot, noexec, requiretty, ...) (OpenSCAP) | not kept | one admin user; Debian's defaults |
| TMOUT, legal banner, root mail forwarding, user init file modes (both) | not kept | the organization's choice or no gain |
| auditd, AIDE, process accounting, sysstat, malware scanner, debsums (both) | not kept | the integrity checks (Part 2) instead |
| CPU mitigation and poisoning boot options (OpenSCAP) | not kept | kernel defaults mitigate; poisoning costs throughput; changing GRUB on installed firewalls needs a reboot |
| compilers (Lynis) | not kept | dkms builds jool's module after a kernel upgrade |
| fail2ban, needrestart, apt-listbugs/-changes, USB/firewire storage, automatic upgrades (Lynis) | not kept | Portitor's login limits, maintenance runs and reboots; USB carries backups |

**As built**: `deploy/hardening/` (`90-portitor-hardening.conf` in
`/etc/sysctl.d`, `90-portitor.conf` in `/etc/ssh/sshd_config.d`,
`portitor-hardening-modules.conf` in `/etc/modprobe.d`), installed by
install.py's `install_hardening` on every install and update (the ISO
installs through install.py). It writes the sysctls to `/proc/sys` from its
own file only (restarting systemd-sysctl would apply every file again over
the agent's per-interface values), reloads sshd only when `sshd -t` accepts
the drop-in (otherwise removes it and warns), and applies nothing in a chroot.
`iso/hardening-test.sh` checks the running system (48 checks: the sysctls
against the tree's file, `sshd -T`, a classical-only key exchange refused, the
modules, the modes), run by `iso/test.sh` and `iso/test-update.sh`. Portitor's
own SSH server (CLI, NETCONF) keeps x/crypto's defaults, ML-KEM first:
x/crypto has no sntrup761, and ML-KEM alone would lock out OpenSSH 8.5 to 9.8
(Ubuntu 22.04 and 24.04). User guide `docs/hardening.md`.

**Lab** (2026-12-04): both hosts pass all 48; OpenSSH with ML-KEM and with
sntrup761@openssh.com alone connect, curve25519 alone is refused; x/crypto's
client (portitor-manager) connects and gets the ECDSA P-256 key; the cluster
kept forwarding; the integrity check raised nothing for the hardening (the
update holds it) and kept the audit tools installed by hand as a finding.

## Decisions

- **D1** (2026-12-04): the check intervals are configurable, with the
  defaults 5 minutes (Rendered) and 6 hours (Packaged, Portitor, Packages).
- **D2** (2026-12-04): a package change made outside the agent's update jobs is
  a finding of its own (class Packages).
- **D3** (2026-12-04): SSH allows post-quantum key exchange only, as in "SSH
  settings"; host keys ed25519 and P-384, RSA user keys from 3072 bits.
  Still to check in the lab: portitor-manager's logins and the clients admins
  use.
- **D4** (2026-12-04): Rendered drift only alerts; it is never re-applied
  automatically.
- **D5** (2026-12-04): Rendered files are compared with the checksums the last
  apply saved (`<state_dir>/integrity-rendered.json`, written with the files),
  never with a fresh render by the running release.
- **D6** (2026-12-04): `install.py` tells the agent when an update begins and
  ends, so updates run from the shell raise no alerts either.
