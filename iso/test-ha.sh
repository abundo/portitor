#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

# End-to-end test of a firewall cluster (make iso-e2e-ha): three QEMU virtual
# machines of iso/vm.sh, installed from test ISOs, on segments of their own
# (VM_NICS: UDP multicast over loopback, the cluster link a cable between the
# two firewalls):
#
#   build/vm-fw1  primary   (iso/test-ha-fw1.answers)  WAN, LAN .1, mgmt 10.9.0.1, link
#   build/vm-fw2  secondary (iso/test-ha-fw2.answers)  WAN, LAN,    mgmt 10.9.0.2, link
#   build/vm-mgr  portitor-manager, the witness (iso/test-ha-mgr.answers): mgmt
#                 10.9.0.10, and LAN 192.168.1.10, the client that pings the cluster
#
# The primary adds the secondary (its secondary string) with an external
# witness, whose string portitor-manager takes. Then, in order, each a
# requirement of dev/design-ha-cluster.md's Tests:
#
#   baseline    fw1 active, fw2 standby; the client reaches the cluster; nothing
#               but LLDP leaves the standby's LAN
#   recreate    the standby's LAN NIC removed from the PCI bus and found again,
#               once raised at once by "another program": nothing leaves it
#   netns       the standby's LAN moved to another namespace and back, then
#               raised: nothing leaves it
#   agent-stop  the active agent stopped (SIGSTOP): the watchdog resets fw1, fw2
#               takes over, fw1 comes back and takes over again (preempt)
#   agent-kill  the active agent killed (systemd restarts it)
#   partition   fw1's management and cluster link cut (QMP set_link): fw2 takes
#               over; then both firewalls' cut: both closed
#   durability  a commit the secondary has copied, then the primary powered off
#               and the secondary promoted: the commit is there; then the old
#               primary back as the secondary, a commit its replica can't copy
#               (portitor-config stopped), the primary off and fw1 promoted: the
#               commit warned and is gone, as docs/cluster.md says
#
# "Never both open" is checked on samples: each firewall writes its gate's
# state every 100 ms (a systemd unit, /root/gate-samples), and the samples of
# the two are compared by their clocks, each corrected by its offset from the
# host's (they differ by up to seconds). fw2 counts as open at a sample of
# fw1's when its samples on both sides are open, so an overlap shorter than
# a sampling interval goes unseen: evidence, not a proof. Logs in build/vm-{fw1,fw2,mgr}. KEEP=1 leaves the
# virtual machines running; REUSE=1 installs nothing when the disks of an
# earlier run's installs are there (build/vm-*/pristine.qcow2); ONLY="baseline
# netns" runs those scenarios alone (setup always runs). Needs what
# iso/test-split.sh needs; HA_PORT (default 23100) picks the multicast ports.
set -euo pipefail

cd "$(dirname "$0")/.."
PASSWORD=$(sed -n 's/^password: *//p' iso/test-ha-fw1.answers)
PORT=${HA_PORT:-23100}
VMS=(fw1 fw2 mgr)
declare -A ID=([fw1]=3 [fw2]=4 [mgr]=5)

log() { printf '\033[1m==> [%dm%02ds] %s\033[0m\n' $((SECONDS / 60)) $((SECONDS % 60)) "$*"; }
fail() { printf '\033[1;31mFAIL: %s\033[0m\n' "$*" >&2; failed=1; }
ok() { echo "ok    $*"; }
die() { echo "$*" >&2; exit 1; }
failed=0

# vm NAME CMD...: iso/vm.sh for one of the three.
vm() {
	local name=$1; shift
	local lan="02=mcast:$((PORT + 1))" mgmt="03=mcast:$((PORT + 2))" nics
	case $name in
	fw1) nics="01=user $lan $mgmt 04=dgram:build/vm-fw1/link.sock,build/vm-fw2/link.sock" ;;
	fw2) nics="01=user $lan $mgmt 04=dgram:build/vm-fw2/link.sock,build/vm-fw1/link.sock" ;;
	mgr) nics="01=mcast:$((PORT + 2)) 02=mcast:$((PORT + 1))" ;;
	esac
	VM_DIR=build/vm-$name VM_ID=${ID[$name]} VM_NICS=$nics VM_QMP=1 iso/vm.sh "$@"
}
# guest NAME CMD...: runs CMD in that virtual machine (iso/qga.py).
guest() { local name=$1; shift; iso/qga.py "build/vm-$name/qga.sock" "$@"; }
# qmp NAME COMMAND [JSON]: QEMU's monitor of that virtual machine.
qmp() { local name=$1; shift; iso/qmp.py "build/vm-$name/qmp.sock" "$@" >/dev/null; }
# cable NAME SUFFIX on|off: plugs or cuts that NIC's cable.
cable() { qmp "$1" set_link "{\"name\": \"n$2\", \"up\": $([[ $3 == on ]] && echo true || echo false)}"; }
# pconfig NAME ARGS...: portitor-config on a firewall, as its service user.
pconfig() { local name=$1; shift; guest "$name" runuser -u portitor -- portitor-config -f /etc/portitor/config.yaml "$@"; }
wants() { [[ -z ${ONLY:-} || " $ONLY " == *" $1 "* ]]; }

# ---------------------------------------------------------------------------
reuse=${REUSE:-}
for name in "${VMS[@]}"; do [[ -f build/vm-$name/pristine.qcow2 ]] || reuse=""; done
if [[ -n $reuse ]]; then
	log "Reusing the installed disks (REUSE=1)"
	for name in "${VMS[@]}"; do cp --sparse=always "build/vm-$name/pristine.qcow2" "build/vm-$name/disk.qcow2"; done
else
	for name in "${VMS[@]}"; do
		mkdir -p "build/vm-$name"
		log "Building the $name test ISO"
		iso/build.sh --answers "iso/test-ha-$name.answers" -o "build/vm-$name/test.iso"
	done
	log "Installing all three (serial consoles in build/vm-*/install.log)"
	pids=()
	for name in "${VMS[@]}"; do
		VM_OFFLINE=1 VM_SERIAL=build/vm-$name/install.log timeout 45m \
			bash -c "PORT=$PORT; declare -A ID=([$name]=${ID[$name]}); $(declare -f vm); vm $name install build/vm-$name/test.iso" &
		pids+=($!)
	done
	for p in "${pids[@]}"; do
		wait "$p" || die "an install failed or timed out; see build/vm-*/install.log"
	done
	for name in "${VMS[@]}"; do cp --sparse=always "build/vm-$name/disk.qcow2" "build/vm-$name/pristine.qcow2"; done
fi

declare -A pid
boot() {
	VM_SERIAL=build/vm-$1/boot.log vm "$1" run 2>/dev/null &
	pid[$1]=$!
}
cleanup() { [[ -n ${KEEP:-} ]] || kill "${pid[@]}" 2>/dev/null || true; }
trap cleanup EXIT

log "Booting all three (serial consoles in build/vm-*/boot.log)"
for name in "${VMS[@]}"; do boot "$name"; done

# up NAME [SECONDS]: waits for the guest agent to answer.
up() {
	local deadline=$((SECONDS + ${2:-300}))
	until guest "$1" true 2>/dev/null; do
		((SECONDS < deadline)) || return 1
		sleep 3
	done
}

log "Waiting for the first-boot setups"
deadline=$((SECONDS + 1200))
for name in "${VMS[@]}"; do
	until guest "$name" test -e /var/lib/portitor/firstboot.done 2>/dev/null; do
		kill -0 "${pid[$name]}" 2>/dev/null || die "the $name virtual machine stopped; see build/vm-$name/boot.log"
		if guest "$name" systemctl is-failed --quiet portitor-firstboot.service 2>/dev/null; then
			guest "$name" tail -n 20 /var/log/portitor-setup.log >&2 || true
			die "the first-boot setup failed in $name"
		fi
		((SECONDS < deadline)) || die "no firstboot.done in $name after 20 minutes; see build/vm-$name/boot.log"
		sleep 10
	done
done

# The interface names, the same on both firewalls: the setup named them
# (names in the answers: wan, lan, mgmt, cluster), found by MAC address.
ifname() { guest fw1 sh -c "ip -o link | grep -i '52:54:00:00:03:$1' | cut -d: -f2 | tr -d ' '"; }
LAN=$(ifname 02)
[[ -n $LAN ]] || die "no LAN interface on fw1"
for name in fw1 fw2; do
	got=$(guest "$name" sh -c "ip -o link | grep -i '52:54:00:00:0${ID[$name]}:02' | cut -d: -f2 | tr -d ' '")
	[[ $got == lan ]] && ok "$name: the setup named its LAN lan" || fail "$name: its LAN is ${got:-missing}, not lan"
done
MGR_LAN=$(guest mgr sh -c "ip -o link | grep -i 52:54:00:00:05:02 | cut -d: -f2 | tr -d ' '")

log "Making the cluster"
secondary=$(guest fw2 portitor-setup --show-join | grep -o 'portitor-secondary:[A-Za-z0-9_-]*') ||
	die "no secondary string from portitor-setup --show-join on fw2"
python3 -I -c '
import base64, json, sys
raw = sys.argv[1].split(":", 1)[1]
d = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
print(json.dumps({"name": d["name"], "address": d["mgmt"], "agent_port": 8443, "config_port": 443,
                  "token": d["token"], "agent_fingerprint": d["agent_fingerprint"],
                  "config_fingerprint": d["config_fingerprint"]}))
' "$secondary" >build/vm-fw1/secondary.json
guest fw1 --put build/vm-fw1/secondary.json /root/secondary.json
guest fw1 sh -c 'runuser -u portitor -- portitor-config -f /etc/portitor/config.yaml add-secondary --external-witness </root/secondary.json' ||
	die "add-secondary failed on fw1"
witness=$(pconfig fw1 witness-string) || die "no witness string on fw1"
guest mgr runuser -u portitor -- portitor-manager -f /etc/portitor/manager.yaml add-witness "$witness" >/dev/null ||
	die "add-witness failed on mgr"
guest mgr systemctl restart portitor-manager.service

# The manager's host is a firewall too (dev/design-manager-host.md): its
# ruleset loaded (portitor-manager's port opened), its own GUI on 8444.
log "The manager's host"
for unit in portitor-agent portitor-config portitor-manager; do
	guest mgr systemctl is-active --quiet "$unit.service" && ok "mgr: $unit running" || fail "mgr: $unit not running"
done
guest mgr nft list table inet firewall >/dev/null && ok "mgr: ruleset loaded" || fail "mgr: no ruleset"
guest mgr python3 -c '
import ssl, urllib.request
urllib.request.urlopen("https://127.0.0.1:8444/api/version", context=ssl._create_unverified_context(), timeout=10).read()' &&
	ok "mgr: portitor-config answers on 8444" || fail "mgr: portitor-config does not answer on 8444"
guest mgr grep -q 'https://127.0.0.1:8444' /var/lib/portitor-manager/portal.json &&
	ok "mgr: portitor-manager lists this host" || fail "mgr: portitor-manager does not list this host"
guest mgr sh -c "nft list table inet firewall | grep -q 'dport 443'" &&
	ok "mgr: portitor-manager opened" || fail "mgr: no rule for portitor-manager"

# state NAME: the firewall's cluster state (active, standby, fenced, stale),
# "down" when it doesn't answer.
state() {
	guest "$1" portitor show cluster --json 2>/dev/null |
		python3 -I -c 'import json, sys; print(json.load(sys.stdin).get("state") or "none")' 2>/dev/null || echo down
}
# await NAME STATE SECONDS: waits for that state.
await() {
	local deadline=$((SECONDS + $3)) s
	while :; do
		s=$(state "$1")
		[[ $s == "$2" ]] && return 0
		((SECONDS < deadline)) || { echo "      $1 is $s, not $2, after $3 s" >&2; return 1; }
		sleep 2
	done
}
witnessed() {
	guest "$1" portitor show cluster --json 2>/dev/null |
		python3 -I -c 'import json, sys; sys.exit(0 if json.load(sys.stdin).get("witness_seen") else 1)'
}
settled() {
	await fw1 active "${1:-180}" && await fw2 standby 60
}

log "Waiting for the cluster to settle"
settled 300 || die "the cluster did not settle"
deadline=$((SECONDS + 120))
# witness_seen is the witness's last vote: the active host's alone.
until witnessed fw1; do
	((SECONDS < deadline)) || die "the witness's vote doesn't reach fw1"
	sleep 3
done
ok "fw1 active, fw2 standby, fw1 holding the witness's vote"

# Cluster access (dev/design-manager-host.md, part 4): the cluster in
# portitor-manager's list, then its access rules written; from the cluster's
# LAN, ports 2201 and 2202 of the manager's LAN address reach each firewall's
# SSH on the management network.
log "Cluster access through the manager"
fp1=$(pconfig fw1 fingerprint) && fp2=$(pconfig fw2 fingerprint) || die "no fingerprints of the firewalls"
printf '%s\n' configure "set cluster lab witness false" \
	"set cluster lab primary url https://10.9.0.1:443" "set cluster lab primary fingerprint $fp1" \
	"set cluster lab secondary url https://10.9.0.2:443" "set cluster lab secondary fingerprint $fp2" \
	"commit now" >build/vm-mgr/cluster.cli
guest mgr --put build/vm-mgr/cluster.cli /root/cluster.cli
guest mgr sh -c 'runuser -u portitor -- portitor-manager -f /etc/portitor/manager.yaml cli </root/cluster.cli' >/dev/null &&
	ok "mgr: the cluster added" || fail "mgr: the cluster not added"
if guest mgr runuser -u portitor -- portitor-manager -f /etc/portitor/manager.yaml cluster-access lab; then
	ok "mgr: cluster access written"
else
	fail "mgr: cluster-access failed"
fi
guest mgr sh -c "nft list table inet firewall | grep -q 'dnat'" && ok "mgr: DNAT rules loaded" || fail "mgr: no DNAT rules"
for port in 2201 2202; do
	if guest fw1 timeout 10 bash -c "exec 3<>/dev/tcp/192.168.1.10/$port && head -c 4 <&3" | grep -q '^SSH-'; then
		ok "fw1: SSH banner through the manager's port $port"
	else
		fail "fw1: no SSH banner through the manager's port $port"
	fi
done

# --- samples of the gates ----------------------------------------------------
SAMPLER='while :; do n=$(nft list table netdev portitor_gate 2>/dev/null | grep -c "policy accept"); echo "$(date +%s.%N) $n"; sync /root/gate-samples; sleep 0.1; done'
sample_start() {
	for name in fw1 fw2; do
		guest "$name" sh -c "systemctl stop gate-sampler 2>/dev/null; rm -f /root/gate-samples; systemd-run --quiet --unit=gate-sampler sh -c '$SAMPLER >>/root/gate-samples'" ||
			echo "      no sampler on $name" >&2
	done
}
# offset NAME: how far NAME's clock is ahead of the host's, in seconds, to
# within the guest agent's round trip.
offset() {
	local t0 g t1
	t0=$(date +%s.%N); g=$(guest "$1" date +%s.%N); t1=$(date +%s.%N)
	python3 -I -c "import sys; print(float(sys.argv[2]) - (float(sys.argv[1]) + float(sys.argv[3])) / 2)" "$t0" "$g" "$t1"
}
# The samples are synced as they come: the watchdog's reset would lose them.
# sample_check WHAT: fails WHAT if the samples show both gates open at once.
sample_check() {
	for name in fw1 fw2; do
		guest "$name" systemctl stop gate-sampler 2>/dev/null || true
		guest "$name" cat /root/gate-samples >"build/vm-$name/gate-samples" 2>/dev/null || : >"build/vm-$name/gate-samples"
	done
	local out slug=${1// /-} off1 off2
	off1=$(offset fw1) off2=$(offset fw2)
	for name in fw1 fw2; do cp "build/vm-$name/gate-samples" "build/vm-$name/gate-samples-$slug"; done
	if out=$(python3 -I - "build/vm-fw1/gate-samples-$slug" "build/vm-fw2/gate-samples-$slug" "$off1" "$off2" <<'EOF'
import bisect, sys
def load(p):
    rows = []
    for line in open(p):
        try:
            t, n = line.split()
            rows.append((float(t), int(n) > 0))
        except ValueError:
            pass
    return rows
# The guests' clocks differ (by more than a second): each to the host's.
def shift(rows, off):
    return [(t - off, o) for t, o in rows]
a, b = shift(load(sys.argv[1]), float(sys.argv[3])), shift(load(sys.argv[2]), float(sys.argv[4]))
if not a or not b:
    sys.exit("no samples")
bt = [t for t, _ in b]
both = []
for t, open_a in a:
    if not open_a:
        continue
    i = bisect.bisect_right(bt, t) - 1
    # fw2 open at t: its samples on both sides of t are open, close by (a
    # host that stopped sampling, reset, is not known to be open). One side
    # alone is not: a handover closes one and opens the other within a
    # sampling interval.
    if 0 <= i < len(b) - 1 and b[i][1] and b[i + 1][1] and bt[i + 1] - bt[i] < 0.5:
        both.append(t)
print(f"{len(a)} and {len(b)} samples, both open in {len(both)}")
sys.exit(1 if both else 0)
EOF
	); then
		ok "$1: never both open ($out)"
	else
		fail "$1: both gates open ($out; build/vm-fw*/gate-samples-$slug)"
	fi
}

# silent NAME SECONDS WHAT: nothing but LLDP leaves NAME's LAN for SECONDS
# while the client pings the cluster. tcpdump on "any" outlives a device that
# is made again; it sees what passed the gate (its tap is after the egress hook).
silent_start() {
	guest "$1" sh -c "systemctl stop lan-watch 2>/dev/null; rm -f /root/lan-out; systemd-run --quiet --unit=lan-watch sh -c 'tcpdump -lnni any -Q out -e not ether proto 0x88cc >/root/lan-out 2>/dev/null'"
	guest mgr sh -c "systemctl stop pinger 2>/dev/null; systemd-run --quiet --unit=pinger ping -i 0.2 -I $MGR_LAN 192.168.1.1"
}
silent_check() {
	local name=$1 what=$2 out
	guest mgr systemctl stop pinger 2>/dev/null || true
	guest "$name" systemctl stop lan-watch 2>/dev/null || true
	out=$(guest "$name" sh -c "grep -E '^[0-9:.]+ +$LAN ' /root/lan-out | head -n 5" 2>/dev/null)
	if [[ -z $out ]]; then
		ok "$what: nothing left $name's LAN ($LAN) but LLDP"
	else
		fail "$what: frames left $name's LAN ($LAN) while it was closed"
		printf '%s\n' "$out" | sed 's/^/      /' >&2
	fi
}
held() {
	guest "$1" sh -c "nft -j list table netdev portitor_gate | grep -q '\"$LAN\"'"
}

# --- scenarios ---------------------------------------------------------------
if wants baseline; then
	log "baseline"
	guest mgr ping -c 5 -W 2 -I "$MGR_LAN" 192.168.1.1 >/dev/null && ok "the client reaches the cluster on the LAN" ||
		fail "the client does not reach 192.168.1.1"
	silent_start fw2
	sleep 15
	silent_check fw2 "standby"
	# fw1's firewall is "firewall", the name setup gives the first one.
	pconfig fw1 api GET '/api/config/candidate/system/firewall=firewall?action=check' >build/vm-fw1/check.json 2>&1 &&
		grep -q '"failover-ready": *true' build/vm-fw1/check.json && ok "the cluster's check passes" ||
		fail "the cluster's check (build/vm-fw1/check.json)"
fi

if wants recreate; then
	for rogue in "" yes; do
		what="the standby's LAN NIC made again${rogue:+, raised at once by another program}"
		log "recreate: $what"
		silent_start fw2
		sleep 2
		raise=""
		[[ -z $rogue ]] || raise="for i in \$(seq 200); do ip link set $LAN up 2>/dev/null && break; sleep 0.01; done"
		guest fw2 sh -c "
			dev=\$(readlink -f /sys/class/net/$LAN/device)
			echo 1 >\$dev/remove
			sleep 1
			echo 1 >/sys/bus/pci/rescan
			$raise
			true" || fail "$what: the PCI remove and rescan"
		sleep 10
		silent_check fw2 "$what"
		held fw2 && ok "$what: the gate holds it again" || fail "$what: the gate does not hold $LAN"
		[[ $(state fw2) == standby && $(state fw1) == active ]] || fail "$what: the cluster changed state"
	done
fi

if wants netns; then
	what="the standby's LAN moved to another namespace and back, then raised"
	log "netns: $what"
	silent_start fw2
	sleep 2
	guest fw2 sh -c "ip netns add gate-test && ip link set $LAN netns gate-test && sleep 1 &&
		ip -n gate-test link set $LAN netns 1 && ip link set $LAN up; ip netns del gate-test" || fail "$what: moving it"
	sleep 10
	silent_check fw2 "$what"
	held fw2 && ok "$what: the gate holds it again" || fail "$what: the gate does not hold $LAN"
fi

if wants agent-stop; then
	log "agent-stop: the active agent stopped (SIGSTOP)"
	boot_id=$(guest fw1 cat /proc/sys/kernel/random/boot_id)
	sample_start
	guest fw1 systemctl kill -s STOP portitor-agent.service
	await fw2 active 60 && ok "fw2 took over" || fail "fw2 did not take over after fw1's agent stopped"
	sleep 10
	up fw1 300 || fail "fw1 did not come back after its watchdog reset"
	[[ $(guest fw1 cat /proc/sys/kernel/random/boot_id) != "$boot_id" ]] && ok "the watchdog reset fw1" ||
		fail "fw1 was not reset: its agent stays stopped"
	guest fw1 systemctl kill -s CONT portitor-agent.service 2>/dev/null || true
	settled 240 && ok "fw1 came back and took over again (preempt)" || fail "the cluster did not return to fw1"
	sample_check "agent-stop"
fi

if wants agent-kill; then
	log "agent-kill: the active agent killed (SIGKILL)"
	sample_start
	guest fw1 systemctl kill -s KILL portitor-agent.service
	sleep 20
	settled 240 && ok "the cluster settled on fw1 again" || fail "the cluster did not settle after the kill"
	sample_check "agent-kill"
fi

if wants partition; then
	log "partition: fw1's management and cluster link cut"
	sample_start
	cable fw1 03 off; cable fw1 04 off
	await fw2 active 60 && ok "fw2 took over" || fail "fw2 did not take over from the cut-off fw1"
	s1=$(state fw1)
	if [[ $s1 == fenced || $s1 == standby ]]; then ok "fw1 closed ($s1)"; else fail "fw1 did not close: $s1"; fi
	cable fw1 03 on; cable fw1 04 on
	settled 240 && ok "fw1 back and active again" || fail "the cluster did not return to fw1 after the cut"
	sample_check "partition of fw1"

	log "partition: both firewalls cut off"
	sample_start
	for name in fw1 fw2; do cable "$name" 03 off; cable "$name" 04 off; done
	sleep 30
	s1=$(state fw1) s2=$(state fw2)
	[[ $s1 != active && $s2 != active ]] && ok "both closed ($s1, $s2)" || fail "both cut off: fw1 $s1, fw2 $s2"
	for name in fw1 fw2; do cable "$name" 03 on; cable "$name" 04 on; done
	settled 240 && ok "the cluster recovered by itself" || fail "the cluster did not recover after the cut"
	sample_check "partition of both"
fi

if wants durability; then
	# commit NAME HOST: a host object committed on that firewall; prints the
	# commit's answer (JSON, with its replication).
	commit() {
		pconfig "$1" set host "$2" addresses=198.51.100.7 >/dev/null &&
			pconfig "$1" api POST /api/deploy/apply '{"confirm_timeout": 0}'
	}
	has_host() { pconfig "$1" api GET "/api/config/running/objects/host=$2" 2>/dev/null | grep -q 198.51.100.7; }
	poweroff() { qmp "$1" quit || true; wait "${pid[$1]}" 2>/dev/null || true; }

	log "durability: a commit the secondary copied, then the primary lost"
	out=$(commit fw1 durability-a) || fail "commit on fw1: $out"
	# Not the answer's "replication": a console commit runs in a process of
	# its own, which the replica's reports never reach. The copy itself:
	deadline=$((SECONDS + 30))
	until has_host fw2 durability-a; do
		((SECONDS < deadline)) || { fail "fw2 has not copied the commit after 30 s"; break; }
		sleep 2
	done
	has_host fw2 durability-a && ok "the commit is copied to fw2"
	poweroff fw1
	await fw2 active 60 || fail "fw2 did not take over from the powered-off fw1"
	if out=$(pconfig fw2 promote 2>&1); then ok "fw2 promoted"; else fail "promote on fw2: $out"; fi
	has_host fw2 durability-a && ok "the copied commit survives the promotion" || fail "durability-a is missing on the promoted fw2"

	log "durability: fw1 back as the secondary"
	boot fw1
	up fw1 300 || fail "fw1 did not boot"
	await fw1 standby 300 && ok "the old primary is caught up as the standby" || fail "fw1 is not the standby"

	log "durability: a commit the secondary did not copy, then the primary lost"
	sleep 20 # the replica's first copy
	guest fw1 systemctl stop portitor-config.service
	out=$(commit fw2 durability-b) || fail "commit on fw2: $out"
	grep -q 'not copied it yet\|"replicated": *false' <<<"$out" && ok "the commit warns that it is not copied" ||
		fail "no warning of an uncopied commit: $out"
	poweroff fw2
	guest fw1 systemctl start portitor-config.service
	await fw1 active 60 || fail "fw1 did not take over from the powered-off fw2"
	sleep 10 # portitor-config's start
	if out=$(pconfig fw1 promote 2>&1); then ok "fw1 promoted"; else fail "promote on fw1: $out"; fi
	has_host fw1 durability-a && ok "the earlier copied commit is there" || fail "durability-a is missing on fw1"
	! has_host fw1 durability-b && ok "the uncopied commit is gone, as documented" ||
		fail "durability-b is on fw1, which never copied it: docs/cluster.md says it is lost"
fi

if ((failed)); then
	log "FAILED (logs in build/vm-fw1/, build/vm-fw2/ and build/vm-mgr/)"
	exit 1
fi
log "All checks passed"
[[ -z ${KEEP:-} ]] || echo "The virtual machines keep running (PIDs ${pid[*]})"
