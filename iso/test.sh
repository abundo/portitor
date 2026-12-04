#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

# End-to-end test of the installer ISO and the first-boot setup in the QEMU
# virtual machine of iso/vm.sh (make iso-e2e):
#
#   iso/test.sh            build a test ISO (iso/build.sh --test), install, boot, check
#   iso/test.sh ISO        install and check this test ISO
#
# Checks, through the QEMU guest agent and the GUI: the first-boot setup
# finished, the Portitor units run, the LAN has iso/test.answers' address,
# the admin logs in and portitor-config reaches the agent. Then, on the kernel
# the ISO ships: dev/lab/gate-test.py --ship, the HA gate against
# render.Gate's ruleset (NO_GATE=1 skips it). Then a backup restored on a
# fresh appliance: a WireGuard interface with its private key (a secret) is
# committed and backed up, the disk goes back to the state just after the
# install (a copy taken then), the first boot runs again, the backup is
# restored and committed, and the key must be the same (NO_RESTORE=1 skips
# it). Logs in build/vm/.
# KEEP=1 leaves the virtual machine running afterwards (GUI on
# https://127.0.0.1:$VM_GUI_PORT/). Needs qemu-system-x86_64 (KVM, else slow),
# python3, curl and go (for the gate's ruleset).
set -euo pipefail

cd "$(dirname "$0")/.."
DIR=build/vm
export VM_GUI_PORT=${VM_GUI_PORT:-28443}
GUI=https://127.0.0.1:$VM_GUI_PORT
PASSWORD=$(sed -n 's/^password: *//p' iso/test.answers)
LAN_ADDRESS=$(sed -n 's/^address: *//p' iso/test.answers)

log() { printf '\033[1m==> [%dm%02ds] %s\033[0m\n' $((SECONDS / 60)) $((SECONDS % 60)) "$*"; }
fail() { printf '\033[1;31mFAIL: %s\033[0m\n' "$*" >&2; failed=1; }
failed=0

mkdir -p "$DIR"
iso=${1:-}
if [[ -z $iso ]]; then
	iso=$DIR/test.iso
	log "Building the test ISO"
	iso/build.sh --test -o "$iso"
fi

log "Installing (serial console in $DIR/install.log)"
VM_OFFLINE=1 VM_SERIAL=$DIR/install.log timeout 45m iso/vm.sh install "$iso" ||
	{ echo "the install failed or timed out; see $DIR/install.log" >&2; exit 1; }

# The disk as the installer left it, before the first boot: a fresh appliance
# for the restore below.
cp --sparse=always "$DIR/disk.qcow2" "$DIR/pristine.qcow2"

vm=""
boot() {
	log "Booting (serial console in $DIR/boot$1.log)"
	VM_SERIAL=$DIR/boot$1.log iso/vm.sh run 2>/dev/null &
	vm=$!
}
cleanup() { [[ -n ${KEEP:-} ]] || kill "$vm" 2>/dev/null || true; }
trap cleanup EXIT

# guest CMD...: runs CMD in the guest through the QEMU guest agent, prints
# its output and exits with its status (255: no guest agent).
guest() { iso/qga.py "$DIR/qga.sock" "$@"; }
# pconfig ARGS...: portitor-config in the guest, as its service user.
pconfig() { guest runuser -u portitor -- portitor-config -f /etc/portitor/config.yaml "$@"; }

wait_firstboot() {
	log "Waiting for the first-boot setup"
	local deadline=$((SECONDS + 1200))
	until guest test -e /var/lib/portitor/firstboot.done 2>/dev/null; do
		kill -0 "$vm" 2>/dev/null || { echo "the virtual machine stopped; see $DIR/boot*.log" >&2; exit 1; }
		if guest systemctl is-failed --quiet portitor-firstboot.service 2>/dev/null; then
			echo "the first-boot setup failed:" >&2
			guest tail -n 20 /var/log/portitor-setup.log >&2 || true
			exit 1
		fi
		((SECONDS < deadline)) || { echo "no firstboot.done after 20 minutes; see $DIR/boot*.log" >&2; exit 1; }
		sleep 10
	done
}
boot ""
wait_firstboot

log "Checking"
check() {
	local what=$1; shift
	if out=$(guest "$@" 2>&1); then
		echo "ok    $what"
	else
		fail "$what"
		printf '%s\n' "$out" | sed 's/^/      /' >&2
	fi
}
check "first-boot setup did not fail" sh -c '! systemctl is-failed --quiet portitor-firstboot.service'
for unit in portitor-agent portitor-config; do
	check "$unit running" systemctl is-active --quiet "$unit.service"
done
check "no failed units" sh -c 'test -z "$(systemctl list-units --failed --plain --no-legend)" || { systemctl list-units --failed --plain --no-legend; false; }'
check "LAN has $LAN_ADDRESS" sh -c "ip -o addr show | grep -qF ' $LAN_ADDRESS '"
check "nftables firewall table loaded" nft list table inet firewall
check "boot-time policy enabled" systemctl is-enabled --quiet portitor-early.service
check "no boot-time policy left after the apply" sh -c '! nft list table inet portitor_early >/dev/null 2>&1'
# (The installation had no network, so apt has no lists to name the origin of
# the installed version; ISC's builds carry ".gbp" or "+isc" in theirs, Debian's don't.)
check "bind9 from ISC's repository" sh -c "dpkg-query -W -f '\${Version}' bind9 | grep -qE '\.gbp|\+isc'"
check "ISC's apt source is there for updates" grep -rqF bind.debian.net/bind /etc/apt/sources.list.d
check "jool's kernel module is built" sh -c "dkms status | grep -q jool.*installed"
check "headers match the kernel that boots" sh -c 'test -d /lib/modules/$(uname -r)/build'

# hardening: Portitor's hardening as it runs (iso/hardening-test.sh, with
# this tree's sysctl file as what is expected).
hardening() {
	log "Hardening (iso/hardening-test.sh)"
	guest --put iso/hardening-test.sh /root/hardening-test.sh &&
		guest --put deploy/hardening/90-portitor-hardening.conf /root/hardening-expected.conf || { fail "copy the hardening test"; return; }
	if guest sh /root/hardening-test.sh /root/hardening-expected.conf >"$DIR/hardening-test.log" 2>&1; then
		echo "ok    hardening ($(grep -c '^ok' "$DIR/hardening-test.log") checks)"
	else
		fail "hardening (all of it in $DIR/hardening-test.log)"
		grep '^FAIL' "$DIR/hardening-test.log" | sed 's/^/      /' >&2
	fi
}
hardening

jar=$DIR/cookies
login() {
	rm -f "$jar"
	local deadline=$((SECONDS + 120))
	until curl -skf -o /dev/null "$GUI/api/version"; do
		((SECONDS < deadline)) || break
		sleep 3
	done
	curl -skf -c "$jar" -o /dev/null -H 'Content-Type: application/json' \
		-d "{\"username\":\"portitor\",\"password\":\"$PASSWORD\"}" "$GUI/api/login"
}
if login; then
	echo "ok    GUI login"
	if status=$(curl -skf -b "$jar" "$GUI/api/agent/status"); then
		echo "ok    portitor-config reaches the agent"
	else
		fail "GET /api/agent/status"
		echo "      $status" >&2
	fi
else
	fail "GUI login at $GUI"
fi

if [[ -z ${NO_GATE:-} ]]; then
	log "The cluster gate on the kernel the ISO ships (dev/lab/gate-test.py --ship)"
	PORTITOR_GATE_OUT=$PWD/$DIR/gate.nft go test -count=1 -run '^TestGate$' ./internal/render >/dev/null
	guest --put dev/lab/gate-test.py /root/gate-test.py
	guest --put "$DIR/gate.nft" /root/gate.nft
	if guest env GATE_RULES=/root/gate.nft PATH=/usr/sbin:/usr/bin:/sbin:/bin python3 /root/gate-test.py --ship >"$DIR/gate-test.log" 2>&1; then
		echo "ok    gate-test.py --ship on $(head -n 1 "$DIR/gate-test.log")"
	else
		fail "gate-test.py --ship (all of it in $DIR/gate-test.log)"
		grep -E '^(FAIL|kernel)' "$DIR/gate-test.log" | sed 's/^/      /' >&2
	fi
	grep '^INFO' "$DIR/gate-test.log" | sed 's/^/      /'
fi

if [[ -z ${NO_RESTORE:-} ]]; then
	log "A backup restored on a fresh appliance"
	key=$(guest wg genkey | tr -d '\n')
	pconfig set interface wgtest type=wireguard enabled=true addresses=10.99.0.1/24 >/dev/null
	pconfig set wireguard wgtest listen-port=51999 "private-key=$key" >/dev/null
	pconfig commit --confirm 0
	check "the WireGuard key is in use" sh -c "test \"\$(wg show wgtest private-key)\" = '$key'"
	backup=$DIR/backup.tar.age
	curl -skf -b "$jar" -H 'Content-Type: application/json' -d '{"passphrase":"a test passphrase"}' \
		"$GUI/api/backup" -o "$backup" || fail "backup download"

	kill "$vm"; wait "$vm" 2>/dev/null || true
	cp --sparse=always "$DIR/pristine.qcow2" "$DIR/disk.qcow2"
	boot -fresh
	wait_firstboot
	check "the fresh appliance has no WireGuard interface" sh -c '! ip link show wgtest'
	login || fail "GUI login on the fresh appliance"
	python3 -c 'import base64, json, sys; print(json.dumps({"data": base64.b64encode(open(sys.argv[1], "rb").read()).decode(), "passphrase": "a test passphrase"}))' \
		"$backup" >"$DIR/restore.json"
	if out=$(curl -sk -b "$jar" -H 'Content-Type: application/json' --data-binary @"$DIR/restore.json" "$GUI/api/backup/restore" 2>&1) &&
		grep -q '"restored":true' <<<"$out"; then
		echo "ok    backup restored"
	else
		fail "restore: $out"
	fi
	check "commit after the restore" runuser -u portitor -- portitor-config -f /etc/portitor/config.yaml commit --confirm 0
	check "the WireGuard key came back with the backup" sh -c "test \"\$(wg show wgtest private-key)\" = '$key'"
	check "no failed units after the restore" sh -c 'test -z "$(systemctl list-units --failed --plain --no-legend)" || { systemctl list-units --failed --plain --no-legend; false; }'
fi

if ((failed)); then
	log "FAILED (logs in $DIR/)"
	exit 1
fi
log "All checks passed"
[[ -z ${KEEP:-} ]] || echo "The virtual machine keeps running (PID $vm): $GUI/"
