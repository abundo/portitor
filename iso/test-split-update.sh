#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

# End-to-end test of an update of the split setup from a published release to
# this tree (make iso-e2e-split-update), in two QEMU virtual machines of
# iso/vm.sh as iso/test-split.sh has them:
#
#   iso/test-split-update.sh          from the latest GitHub release
#   iso/test-split-update.sh v1.0.0   from this release (1.0.0 or later)
#
#   build/vm-sup-fw   role agent  (iso/test-split-fw.answers), LAN 192.168.1.1
#   build/vm-sup-web  role web    (iso/test-split-web.answers), 192.168.1.10
#
# Builds the old release's two test ISOs with that release's own iso/ files,
# installs and boots both, joins the firewall to portitor-manager, the portal to
# the firewall's portitor-config (portitor-setup --join with its portal
# string), and deploys through portitor-manager. Then the web VM gets SSH as root
# to the firewall and runs this tree's install.py --local there, as a
# transient unit, with no host given: it must find the firewall in
# portitor-manager's configuration and update it first. Afterwards: the
# versions, the units, the interfaces kept, the data directory's layout.json,
# the GUI login through the portal at
# /fw/fw/, portitor-config reaching its agent and a deploy. Logs in
# build/vm-sup-*. KEEP=1 leaves the virtual machines running. Needs what
# iso/test-split.sh needs, and gh or curl to reach GitHub.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=${GITHUB_REPO:-abundo/portitor}
PASSWORD=$(sed -n 's/^password: *//p' iso/test-split-web.answers)

log() { printf '\033[1m==> [%dm%02ds] %s\033[0m\n' $((SECONDS / 60)) $((SECONDS % 60)) "$*"; }
fail() { printf '\033[1;31mFAIL: %s\033[0m\n' "$*" >&2; failed=1; }
failed=0

from=${1:-}
if [[ -z $from ]]; then
	if command -v gh >/dev/null && { [[ -n ${GH_TOKEN:-}${GITHUB_TOKEN:-} ]] || gh auth status >/dev/null 2>&1; }; then
		from=$(gh release view -R "$REPO" --json tagName -q .tagName)
	else
		from=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" |
			python3 -c 'import json, sys; print(json.load(sys.stdin)["tag_name"])')
	fi
fi
[[ $from == v* ]] || from=v$from

# vm NAME CMD...: iso/vm.sh for the firewall (fw) or portitor-manager (web).
vm() {
	local name=$1; shift
	local id=1 other=web
	[[ $name == fw ]] || id=2 other=fw
	VM_DIR=build/vm-sup-$name VM_ID=$id \
		VM_LAN="build/vm-sup-$name/lan.sock,build/vm-sup-$other/lan.sock" iso/vm.sh "$@"
}
# guest NAME CMD...: runs CMD in that virtual machine (iso/qga.py).
guest() { local name=$1; shift; iso/qga.py "build/vm-sup-$name/qga.sock" "$@"; }
put() { iso/qga.py "build/vm-sup-$1/qga.sock" --put "$2" "$3"; }

# The old release's ISOs, built with its own iso/ files: this tree's
# first-boot setup runs commands an old release does not have.
old=$(mktemp -d build/sup-old.XXXXXX)
trap 'rm -rf "$old"' EXIT
git archive "$from" | tar -x -C "$old"
for name in fw web; do
	mkdir -p "build/vm-sup-$name"
	log "Building the $name test ISO of $from"
	(cd "$old" && iso/build.sh --release "$from" --answers "iso/test-split-$name.answers" \
		-o "$OLDPWD/build/vm-sup-$name/from.iso")
done

# This tree's release archive, as iso/build.sh makes it.
log "Building this tree's release archive"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 make -s release
to=$(build/portitor-agent --version | awk '{ print $NF }')
stage=$(mktemp -d build/sup-stage.XXXXXX)
cp build/portitor-manager build/portitor-agent install.py LICENSE README.md "$stage/"
cp -r deploy "$stage/"
mkdir -p "$stage/iso" && cp iso/portitor-setup.py iso/portitor-setup.bash "$stage/iso/"
tar -czf build/vm-sup-web/to.tar.gz -C "$stage" .
rm -rf "$stage" "$old"
log "Updating $from -> $to"

log "Installing both (serial consoles in build/vm-sup-{fw,web}/install.log)"
pids=()
for name in fw web; do
	VM_SERIAL=build/vm-sup-$name/install.log timeout 45m bash -c "$(declare -f vm); vm $name install build/vm-sup-$name/from.iso" &
	pids+=($!)
done
for i in 0 1; do
	wait "${pids[i]}" || { echo "an install failed or timed out; see build/vm-sup-*/install.log" >&2; exit 1; }
done

log "Booting both (serial consoles in build/vm-sup-{fw,web}/boot.log)"
declare -A pid
for name in fw web; do
	VM_SERIAL=build/vm-sup-$name/boot.log vm "$name" run 2>/dev/null &
	pid[$name]=$!
done
cleanup() { [[ -n ${KEEP:-} ]] || kill "${pid[@]}" 2>/dev/null || true; }
trap cleanup EXIT

log "Waiting for the first-boot setups"
deadline=$((SECONDS + 1200))
for name in fw web; do
	until guest "$name" test -e /var/lib/portitor/firstboot.done 2>/dev/null; do
		kill -0 "${pid[$name]}" 2>/dev/null || { echo "the $name virtual machine stopped; see build/vm-sup-$name/boot.log" >&2; exit 1; }
		if guest "$name" systemctl is-failed --quiet portitor-firstboot.service 2>/dev/null; then
			echo "the first-boot setup failed in $name:" >&2
			guest "$name" tail -n 20 /var/log/portitor-setup.log >&2 || true
			exit 1
		fi
		((SECONDS < deadline)) || { echo "no firstboot.done in $name after 20 minutes; see build/vm-sup-$name/boot.log" >&2; exit 1; }
		sleep 10
	done
done

check() {
	local name=$1 what=$2; shift 2
	if out=$(guest "$name" "$@" 2>&1); then
		echo "ok    $name: $what"
	else
		fail "$name: $what"
		printf '%s\n' "$out" | sed 's/^/      /' >&2
	fi
}

# The GUI's API from inside the web VM (python3: curl may not be installed):
# gui BASE get PATH prints the answer, gui BASE deploy applies and confirms.
cat >build/vm-sup-web/gui.py <<'EOF'
import http.cookiejar, json, ssl, sys, time, urllib.error, urllib.request
base, password, action = sys.argv[1:4]
ctx = ssl.create_default_context()
ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                 urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    return op.open(urllib.request.Request(base + path, data, {"Content-Type": "application/json"}), timeout=60).read().decode()
def portal_login():
    # Behind portitor-manager (/fw/<name>) its own login comes first.
    req = urllib.request.Request(base.split("/fw/")[0] + "/portal/v1/login",
                                 json.dumps({"user": "portitor", "password": password}).encode(), {"Content-Type": "application/json"})
    op.open(req, timeout=60).close()
for i in range(60):
    try:
        portal_login()
        call("/api/login", {"username": "portitor", "password": password})
        break
    except Exception as e:
        if i == 59:
            sys.exit(f"login at {base}: {e}")
        time.sleep(5)
if action == "get":
    print(call(sys.argv[4]))
elif action == "deploy":
    call("/api/deploy/apply", {"confirm_timeout": 120})
    call("/api/deploy/confirm", {})
EOF
put web build/vm-sup-web/gui.py /root/gui.py >/dev/null
gui() { guest web python3 /root/gui.py "$1" "$PASSWORD" "${@:2}"; }
# The host's and every instance's interfaces, from /api/config.
names_after() { python3 -c 'import json, sys; s = sys.stdin.read(); d = json.JSONDecoder(); a, n = d.raw_decode(s.lstrip()); b = d.raw_decode(s.lstrip()[n:].lstrip())[0]; t = [a, b]; print(sorted([i["name"] for i in t[0]] + [i["name"] for x in t[1] for i in x.get("interface", [])]))'; }

log "Joining the firewall ($from)"
shown=$(guest fw portitor-setup --show-join) || shown=
join=$(grep -o 'portitor-portal:[A-Za-z0-9_-]*' <<<"$shown") ||
	{ echo "no portal string from portitor-setup --show-join on fw" >&2; exit 1; }
check web "portitor-setup --join" portitor-setup --join "$join"
before=https://127.0.0.1/fw/fw
# From 1.1.0 the host's interfaces are the top level's (before, its instance's).
ifaces_before=$({ gui "$before" get /api/config/candidate/interface 2>/dev/null || echo '[]'; echo; gui "$before" get /api/config/candidate/instance; } | names_after) ||
	fail "interfaces before the update"
check web "deploy ($from)" python3 /root/gui.py "$before" "$PASSWORD" deploy
((failed == 0)) || { log "FAILED before the update (logs in build/vm-sup-*/)"; exit 1; }

log "SSH from the web VM to the firewall as root"
guest web sh -c 'mkdir -p -m 0700 /root/.ssh && { test -e /root/.ssh/id_ed25519 || ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519; } &&
	ssh-keyscan -t ed25519 192.168.1.1 >>/root/.ssh/known_hosts 2>/dev/null' >/dev/null
guest web cat /root/.ssh/id_ed25519.pub >build/vm-sup-web/id.pub
guest fw mkdir -p -m 0700 /root/.ssh >/dev/null
put fw build/vm-sup-web/id.pub /root/.ssh/authorized_keys >/dev/null
# The guest agent creates files writable by all, which sshd ignores.
guest fw chmod 0600 /root/.ssh/authorized_keys >/dev/null
check web "ssh root@192.168.1.1" ssh -o BatchMode=yes root@192.168.1.1 true

log "Updating to $to (install.py on the web VM)"
guest web sh -c 'rm -rf /root/portitor-update && mkdir -p /root/portitor-update' >/dev/null
put web build/vm-sup-web/to.tar.gz /root/portitor-update/portitor.tar.gz ||
	{ echo "cannot copy the release archive into the web VM" >&2; exit 1; }
guest web tar -xzf /root/portitor-update/portitor.tar.gz -C /root/portitor-update >/dev/null
guest web systemd-run --unit=portitor-test-update.service --property=RemainAfterExit=yes \
	--setenv=DEBIAN_FRONTEND=noninteractive -- \
	python3 /root/portitor-update/install.py --local /root/portitor-update --yes --skip-self-update --ssh-user root >/dev/null
deadline=$((SECONDS + 900))
while sub=$(guest web systemctl show portitor-test-update.service --property=SubState --value 2>/dev/null) || sub=running
	[[ $sub == running || $sub == start* ]]; do
	((SECONDS < deadline)) || { fail "the update did not finish in 15 minutes"; break; }
	sleep 5
done
guest web journalctl -u portitor-test-update.service --no-pager -o cat >build/vm-sup-web/update.log 2>&1 || true
if [[ $(guest web systemctl show portitor-test-update.service --property=Result --value) == success ]]; then
	echo "ok    install.py --local (output in build/vm-sup-web/update.log)"
else
	fail "install.py --local; see build/vm-sup-web/update.log"
	tail -n 20 build/vm-sup-web/update.log | sed 's/^/      /' >&2
fi

log "Checking $to"
for bin in fw:portitor-agent web:portitor-manager fw:portitor-manager; do
	got=$(guest "${bin%%:*}" "${bin#*:}" --version | awk '{ print $NF }') || got=?
	if [[ ${got#v} == "${to#v}" ]]; then
		echo "ok    ${bin%%:*}: ${bin#*:} $got"
	else
		fail "${bin%%:*}: ${bin#*:} ${got:-?}, want $to"
	fi
done
for name in fw web; do
	check "$name" "no failed units" sh -c 'test -z "$(systemctl list-units --failed --plain --no-legend)" || { systemctl list-units --failed --plain --no-legend; false; }'
done
check fw "portitor-agent running" systemctl is-active --quiet portitor-agent.service
check fw "boot-time policy enabled" systemctl is-enabled --quiet portitor-early.service
check fw "portitor-config running" systemctl is-active --quiet portitor-config.service
check fw "nftables firewall table loaded" nft list table inet firewall
check web "portitor-manager running" systemctl is-active --quiet portitor-manager.service
check web "the portal lists the firewall" sh -c "runuser -u portitor -- portitor-manager -f /etc/portitor/manager.yaml list-firewalls | grep -q 'https://192.168.1.1:443\$'"
check fw "the data directory has its layout" test -s /var/lib/portitor-config/layout.json
portal=https://127.0.0.1/fw/fw
# Since 1.1.0 the host's interfaces are the top level's.
if ifaces_after=$({ gui "$portal" get /api/config/candidate/interface; echo; gui "$portal" get /api/config/candidate/instance || echo '[]'; } | names_after) && [[ $ifaces_after == "$ifaces_before" ]]; then
	echo "ok    interfaces kept through the portal: $ifaces_after"
else
	fail "interfaces: $ifaces_before before, ${ifaces_after:-none} after"
fi
check web "portitor-config reaches its agent" python3 /root/gui.py "$portal" "$PASSWORD" get /api/agent/status
check web "deploy ($to)" python3 /root/gui.py "$portal" "$PASSWORD" deploy

# A manager-only host from before becomes the manager's host
# (dev/design-manager-host.md, part 6): install.py updated its idle agent,
# portitor-setup --convert-manager hands its network to it, keeping its address.
log "Converting the manager ($to)"
check web "the idle agent updated" sh -c '[ "$(portitor-agent --version)" = "$(portitor-manager --version | sed s/portitor-manager/portitor-agent/)" ]'
check web "portitor-setup --convert-manager" sh -c "printf '%s\\n%s\\n' '$PASSWORD' '$PASSWORD' | portitor-setup --convert-manager"
check web "portitor-agent running" systemctl is-active --quiet portitor-agent.service
check web "nftables firewall table loaded" nft list table inet firewall
check web "address kept" sh -c "ip -o addr show | grep -qF ' 192.168.1.10/'"
check web "no ifupdown stanza left" sh -c "! grep -q 'inet static\\|inet dhcp' /etc/network/interfaces"
check web "portitor-manager lists this host" grep -q 'https://127.0.0.1:8444' /var/lib/portitor-manager/portal.json
check web "the firewall still reached through the portal" python3 /root/gui.py "$portal" "$PASSWORD" get /api/agent/status

if ((failed)); then
	log "FAILED (logs in build/vm-sup-fw/ and build/vm-sup-web/)"
	exit 1
fi
log "All checks passed: $from -> $to, split"
[[ -z ${KEEP:-} ]] || echo "The virtual machines keep running (PIDs ${pid[fw]} ${pid[web]})"
