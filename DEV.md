<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Development

The web GUI's frontend is a Vue 3 SPA
that's either served from disk (dev) or embedded into the `portitor-manager`
binary (release build, `-tags release`).

- Go 1.26+ (go.mod pins the `toolchain` that CI and releases build with; with the
  default `GOTOOLCHAIN=auto` an older local Go downloads it)
- Node.js 22.18+ or 24.12+

portitor-config keeps no database: the configuration is the YANG tree
(`candidate.json`, the commits in `deployed/`, the global lists in `global.json`)
and the rest is files (`internal/records`), in the data directory, the directory of
`db.path`. `portitor-config migrate` checks that the directory is one this release
reads (and makes a new one); `start` does the same.

### Frontend stack

Vue 3, Vite, Vue Router, Pinia, Nuxt UI, Axios, Tailwind CSS 4. Linting via `oxlint` + `eslint`, formatting via `prettier`.

### Development setup

Everything runs on your workstation: the agent in
**dry-run** mode (renders files and logs the commands it would run; it writes only
its own state, such as the applied configuration and IP list downloads, under its
`state_dir`, so give it paths of its own), and the web GUI in dev mode.

```sh
make dev-agent         # terminal 1: dry-run agent on https://127.0.0.1:8443
make dev-web           # terminal 2: portitor-config's GUI/API on http://127.0.0.1:8080
make dev-seed          # admin / dev-password-123, a sample home network, agent settings
make dev-portal        # optional: portitor-manager, on http://127.0.0.1:8090/fw/dev/
cd web/frontend && npm install && npm run dev   # optional: Vite with hot reload on :5173
```

`dev/agent.yaml`, `dev/config.yaml` (portitor-config) and `dev/manager.yaml` (portitor-manager)
are the dev configs; runtime files (token,
certificate, rendered configs, agent state, logs, portitor-config's data directory)
go to `dev/run/`. Delete `dev/run/` (or its `*.json*` and `deployed/`) for an empty
configuration.

The packet capture page's viewer, Wiregasm (Wireshark in WebAssembly, about 22 MB
gzipped, GPL-2.0-or-later), is the npm package `@goodtools/wiregasm`: `npm run build`
copies it into `web/static/wiregasm/<version>/`, its LICENSE beside that, and the Vite dev server serves
`node_modules`' copy at `/wiregasm/<version>/`. Upgrading it is an `npm install` in `web/frontend`. Captures need a real agent (the lab); a
dry-run agent refuses them.

Render a document without an agent: `portitor-agent render --sample`, or
`portitor-agent render doc.json`.

### Tests

```sh
make test              # go test ./... and install.py's tests (dev/test_install.py)
make lint              # go vet + oxlint + eslint (fixes in place), mypy on install.py if installed
make fmt               # gofmt + prettier; CI fails on unformatted files
```

- `internal/fwconfig`, `internal/render`: validation and rendering. The render
  tests also run the generated rulesets through real `nft -c` inside an
  unprivileged user namespace (`unshare -rn`), and skip when that isn't possible.
- `internal/agent`: reconcile planning against captured `ip -j` output, and the API
  (auth, apply, commit-confirm and timed rollback) in dry-run. `TestDyndnsInNetns`
  runs a DNS update client in a real namespace; it needs root and opt-in:
  `PORTITOR_NETNS_TEST=1 unshare -rnm sh -c 'mount -t tmpfs none /run && go test -run InNetns ./internal/agent/'`.
- `internal/dyndns`: the DNS update client against an in-memory nameserver and an
  in-memory libdns provider, and TSIG against a real one on localhost.
- `internal/builder`, `web`: a configuration tree in memory or in a temporary data
  directory; `web/testdata/release-1.0.0` is a data directory 1.0.0 left, which
  `TestOpensA100DataDirectory` opens. `TestDeployEndToEnd` drives portitor-config against a real dry-run agent over
  TLS with certificate pinning.

Nothing in `make test` runs a real apply as root; the lab below does.

### Lab: a real apply in containers

`dev/lab/lab.sh` starts two systemd containers with rootless podman and installs
the release build in them, the way README's *Install* does on real machines:

```
            fwlab-wan 198.51.100.0/24              fwlab-lan 192.168.1.0/24
  mgmt ─────────────────────────────── fw ─────────────────────────────── mgmt, clients
  "ISP": dnsmasq DHCP, NAT      eth0 (DHCP client)  eth1 .1                lan0 .2
                                                    eth2 ── fwlab-guest 192.168.50.0/24 (instance guest)
```

- **fwlab-fw** runs `portitor-agent` as root and applies for real: nftables, the
  `fw-guest` namespace, VLAN, WireGuard, veth link, BIND and the DHCP server. Its
  `portitor-config` keeps the configuration (GUI on 192.168.1.1:8444).
- **fwlab-mgmt** runs `portitor-manager`, serving the firewall's GUI over the LAN
  (`/fw/fw/`), and plays the ISP on the firewall's WAN (DHCP and NAT to the outside).

```sh
make lab-up       # images, containers, release build, install; GUI on http://127.0.0.1:28080/fw/fw/, admin / portitor-lab (portal and firewall)
make lab-seed     # the dev/seed.sh network, agent settings
make lab-deploy   # apply (and confirm, when there is something to roll back to)
make lab-install  # after code changes: rebuild and reinstall both binaries
dev/lab/lab.sh client      # a throwaway LAN host with a DHCP lease from the firewall
dev/lab/lab.sh shell fw    # or mgmt; `logs fw|mgmt` follows the journals
make lab-down     # remove containers and networks
make lab-clean    # lab-down, remove the images, stop the ISO test VM, rm -rf build
```

The lab networks have no podman IPAM: addresses come from the agent, dnsmasq, the DHCP server
or `portitor-lab-net.service` (the LAN address the agent listens on before the first
deploy). `LAB_WEB_PORT` changes the published GUI port. Rootless is enough because
`--privileged` stays inside the user namespace. It needs the `wireguard` kernel
module loaded on the host for `wg0`.

### Releases and install.py

#### Release checklist

`make test-all` runs every test that needs no one at the GUI, about 20 minutes,
stopping at the first failure: gofmt and prettier, `make lint test`, govulncheck,
`npm audit`, a GoReleaser snapshot, the lab's apply (`lab-clean lab-up lab-seed
lab-deploy`), `make iso-e2e` and `make iso-e2e-split`. It needs no tag and runs on
uncommitted work. `make release-check TAG=vX.Y.Z` first checks a clean tree, that
the tag is new and the CHANGELOG section, then runs `test-all`. The rest of the list is by hand.

1. **Checks:** `make test`, `make lint` and `make fmt` pass and leave nothing to
   commit; `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` reports nothing
   our code calls (for the standard library, raise `toolchain` in go.mod);
   `cd web/frontend && npm audit --omit=dev`.
2. **Docs:** `git log --oneline <last tag>..` against README's feature list,
   `docs/*.md` (bundled into the GUI's Help) and AGENTS.md's layout and invariants.
   Write the release's section in `CHANGELOG.md` (`## vX.Y.Z`: New, Changed,
   Fixed, Upgrading): the release notes on GitHub are that section
   (`dev/release-notes.sh`), and the release workflow fails without one.
3. **Installer:** if `install.py`, `deploy/` or the packages changed since the last
   tag (`git diff <last tag> -- install.py deploy/ iso/`), `INSTALLER_VERSION` is
   bumped once for the release; a new Debian package is in `AGENT_PACKAGES` and
   `iso/packages.txt`; a new path named or chronyd uses is in `deploy/apparmor/`.
4. **Lab** (a real apply as root): `make lab-clean lab-up lab-seed lab-deploy`, then
   in the GUI deploy a change and let it roll back, deploy and confirm, and check
   with `dev/lab/lab.sh client` that a LAN host gets a lease, resolves names and
   reaches the WAN. Try what changed in this release (BGP/OSPF/VRRP/BFD state
   pages, shaping, nftables import, packet capture, traceroute, console).
5. **Upgrade path:** install the previous release in the lab
   (`./install.py --install <last tag>`), deploy, then update with `--source`:
   migrations run on a populated database, the agent accepts the old document,
   and a deploy afterwards renders nothing unexpected (Preview). `make
   iso-e2e-update` and `make iso-e2e-split-update` do it from the last release's
   ISO, on one host and split.
6. **ISO:** `make iso-e2e` (about 5 minutes) installs a test ISO in a VM and checks
   the first-boot setup, the units and the GUI's reach to the agent.
7. **Backup:** download a backup and restore it.
8. **Tag:** `git tag -s vX.Y.Z && git push origin vX.Y.Z`; follow the release
   workflow, then check the release has both archives, the checksums, the ISO and
   the guide's PDF, that the online guide shows it, and that *Admin → Updates* on
   an installed box lists and installs it.

Pushing a tag `v*` runs `.github/workflows/release.yml`: tests, then GoReleaser
(`.goreleaser.yaml`), with the tag's section of `CHANGELOG.md` as the release
notes, publishes `portitor_<version>_linux_{amd64,arm64}.tar.gz` (both
binaries, `deploy/`, `install.py`) and a checksums file. The `iso` job then builds
the installer ISO from the published amd64 archive (`iso/build.sh --release`) and
attaches `portitor-<tag>-amd64.iso` and its `.sha256` to the release. `install.py` installs from
those.

The `book` job publishes the user guide. `dev/book.sh --pdf <tag>` builds the online
book (`web/frontend`'s `book.html`, `npm run build:book`: the GUI's Help page in a frame
of its own, every chapter also as `<chapter>/index.html`, its links to the repository at
the tag) into `build/book`, and prints its whole book with headless Chrome to
`portitor-guide-<tag>.pdf`, attached to the release. `dev/book-publish.py <tag>
build/book` commits it to the branch `gh-pages`, which GitHub Pages serves
(`https://abundo.github.io/portitor/`): a folder per minor release (`1.3/`, holding
its newest bug fix release's guide), `latest/` a copy of the newest, `versions.json`
for the guide's release picker; a pre-release tag is not published, and an older
release changes nothing. Pages must be on once, serving `gh-pages` from its root
(Settings → Pages). `make book` builds both locally; `python3 -m http.server -d
build/book` serves it. Bump `INSTALLER_VERSION` in it whenever the installer changes: a release's copy
runs the install unless the running copy's version is higher, and a standalone copy
updates itself from the latest release.

From a checkout, `./install.py --source` builds (`make release`, CGO off) and installs
`build/` the same way; add `--dry-run` to see what would change, `--agent HOST` to
target a firewall. A remote agent of another architecture gets a cross-built binary.

An install removes `/usr/share/portitor/wiregasm`, where older installers put
Wiregasm; it is now part of portitor-manager.

`--local PATH` installs a release archive or an extracted release directory without
GitHub (the ISO uses it). `--list --json` is what the agent runs for *Admin → Updates*;
`--install TAG --yes --skip-self-update` is what it runs, in the transient unit
`portitor-update`, to install one.

### Installer ISO

`iso/build.sh` remasters the Debian 13 netinst ISO with xorriso: `preseed.cfg`, new
boot menus (`grub.cfg` for UEFI, `isolinux.cfg` for BIOS), and `/portitor` with the
release archive, `late.sh`/`target.sh` (run at the end of the installation) and the
first-boot setup `portitor-setup.py`, and `/portitor/repo`, an apt repository of
`packages.txt` and its dependencies (downloaded in a Debian 13 container, with ISC's
BIND repository; needs podman or docker), from which `target.sh` installs, so the
installation needs no network. The tests install with `VM_OFFLINE=1`. Building it (`iso/build.sh`, `iso/vm.sh`) is in [dev/arch-appliance-guide.md](dev/arch-appliance-guide.md#building-the-iso).

`make iso-e2e` (`iso/test.sh`) does it all and checks the result: builds a test
ISO, installs and boots it, then checks through the QEMU guest agent and the GUI that
the setup finished, the units run, the LAN address is set and the admin can log in
and reach the agent (logs in `build/vm/`, `KEEP=1` leaves the VM running). By hand:

```sh
iso/build.sh --test
VM_SERIAL=build/vm-install.log iso/vm.sh install build/portitor-<version>-test-amd64.iso
VM_SERIAL=build/vm.log iso/vm.sh run &
curl -k https://127.0.0.1:28443/api/version    # after a minute or two
```

`make iso-e2e-split` (`iso/test-split.sh`) tests the split setup the same way: two
VMs (`build/vm-fw`, role agent, and `build/vm-web`, role web, answers in
`iso/test-split-*.answers`) on a LAN of their own (`VM_LAN` of `iso/vm.sh`: a QEMU
datagram link between their second NICs). portitor-manager serves the firewall with the
manager string of `portitor-setup --show-join` (`portitor-setup --join STRING`), then
the checks run in both VMs, including the GUI login through the portal and the
agent's status from the web VM.

`make iso-e2e-update` (`iso/test-update.sh`, `FROM=vX.Y.Z`, default the latest
GitHub release) tests an update to this tree in `build/vm-update` (GUI on port
28444): it installs a test ISO of the old release, runs the update page's check and
a deploy through the API, copies this tree's release archive in (`iso/qga.py
--put`) and installs it with its `install.py --local` in a transient unit, then
checks both versions, the units, that the interfaces survived the migrations, the
check (installed version) and a deploy again. The GUI's own update job installs
GitHub releases only, so it can't install this tree. The old release's ISO is built
with that release's own `iso/` files (`git archive`), since this tree's first-boot
setup may run commands it lacks.

`make iso-e2e-split-update` (`iso/test-split-update.sh`, `FROM` as above) does the
same for the split setup in `build/vm-sup-fw` and `build/vm-sup-web`: it joins the
firewall as the old release does and deploys, gives the web VM SSH as root to the
firewall, and runs this tree's `install.py --local` there with no host given. That
must find the firewall in portitor-web's database, move the database to the
firewall's portitor-config and list it in `web.yaml`; the checks then log in
through the portal at `/fw/fw/`, compare the interfaces and deploy.

Log in to the GUI as `admin` / `portitor-test`. Without `VM_SERIAL` the serial
console is on stdio; after the first boot you can log in there as `portitor`.
`VM_UEFI=1` boots with OVMF.
