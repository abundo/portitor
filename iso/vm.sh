#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

# A QEMU virtual machine for trying the installer ISO:
#
#   iso/vm.sh install ISO    fresh 8 GB disk, install from ISO, power off at the end
#   iso/vm.sh run            boot the installed disk
#
# NIC 1 (52:54:00:00:00:01) is the WAN, NIC 2 (52:54:00:00:00:02) the LAN
# 192.168.1.0/24, whose QEMU router 192.168.1.2 also reaches the Internet.
# The GUI (192.168.1.1:443) is forwarded to https://127.0.0.1:$VM_GUI_PORT.
# The serial console goes to stdio, or to $VM_SERIAL: a file, or unix:PATH for
# a socket to drive it from a script. An ISO
# from `iso/build.sh --test` installs and sets itself up without questions.
# The QEMU guest agent is on build/vm/qga.sock (try: socat - unix:build/vm/qga.sock,
# then {"execute":"guest-ping"}).
#
# VM_UEFI=1 boots with OVMF instead of the BIOS.
#
# VM_OFFLINE=1 gives the NICs no way out (QEMU's restrict=on: DHCP, and the GUI
# forward, still work), to show that an installation needs no network. The tests
# install this way.
#
# For several virtual machines at once (iso/test-split.sh): VM_DIR (default
# build/vm) holds the disk and sockets, VM_ID=N (0-9, default 0) makes the
# MAC addresses 52:54:00:00:0N:01 and :02, and VM_LAN=LOCAL,REMOTE puts NIC 2
# on a link to another virtual machine instead: unix datagram sockets, this
# one's and the other's (the other's VM_LAN swapped), without QEMU's router
# and GUI forward.
#
# For a firewall cluster (iso/test-ha.sh): VM_NICS replaces both NICs with a
# list, "SUFFIX=KIND ...", each NIC 52:54:00:00:0N:SUFFIX on a link of KIND:
# user (QEMU's NAT, as NIC 1), mcast:PORT (a segment shared by every virtual
# machine with that PORT: UDP multicast on 239.255.43.1 over loopback), or
# dgram:LOCAL,REMOTE (as VM_LAN). VM_QMP=1 adds a QMP socket, $VM_DIR/qmp.sock,
# for iso/qmp.py (set_link cuts a cable; quit pulls the power).
set -euo pipefail

cd "$(dirname "$0")/.."
DIR=${VM_DIR:-build/vm}
DISK=$DIR/disk.qcow2
GUI_PORT=${VM_GUI_PORT:-28443}
MAC=52:54:00:00:0${VM_ID:-0}
restrict=""
[[ -n ${VM_OFFLINE:-} ]] && restrict=,restrict=on

if [[ -n ${VM_LAN:-} ]]; then
	lan_local=${VM_LAN%%,*} lan_remote=${VM_LAN#*,}
	rm -f "$lan_local"
	lan=(-netdev "dgram,id=lan,local.type=unix,local.path=$lan_local,remote.type=unix,remote.path=$lan_remote"
		-device "virtio-net-pci,netdev=lan,mac=$MAC:02")
else
	lan=(-nic "user,model=virtio-net-pci,mac=$MAC:02,net=192.168.1.0/24,host=192.168.1.2,hostfwd=tcp:127.0.0.1:$GUI_PORT-192.168.1.1:443$restrict")
fi

nics=(-nic "user,model=virtio-net-pci,mac=$MAC:01$restrict" "${lan[@]}")
if [[ -n ${VM_NICS:-} ]]; then
	nics=()
	for nic in $VM_NICS; do
		sfx=${nic%%=*} kind=${nic#*=}
		case $kind in
		user) nics+=(-netdev "user,id=n$sfx$restrict") ;;
		mcast:*) nics+=(-netdev "dgram,id=n$sfx,remote.type=inet,remote.host=239.255.43.1,remote.port=${kind#mcast:},local.type=inet,local.host=127.0.0.1,local.port=0") ;;
		dgram:*)
			l=${kind#dgram:}; local_sock=${l%%,*}
			rm -f "$local_sock"
			nics+=(-netdev "dgram,id=n$sfx,local.type=unix,local.path=$local_sock,remote.type=unix,remote.path=${l#*,}") ;;
		*) echo "VM_NICS: $nic: KIND is user, mcast:PORT or dgram:LOCAL,REMOTE" >&2; exit 2 ;;
		esac
		nics+=(-device "virtio-net-pci,netdev=n$sfx,mac=$MAC:$sfx")
	done
fi

args=(
	-machine q35,accel=kvm:tcg -cpu max -m 2048 -smp 2
	-drive "file=$DISK,if=virtio,format=qcow2"
	"${nics[@]}"
	-display none
	-device virtio-serial
	-chardev "socket,path=$DIR/qga.sock,server=on,wait=off,id=qga0"
	-device "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0"
)
[[ -z ${VM_QMP:-} ]] || args+=(-qmp "unix:$DIR/qmp.sock,server=on,wait=off")
if [[ ${VM_SERIAL:-} == unix:* ]]; then
	args+=(-serial "$VM_SERIAL,server=on,wait=off")
elif [[ -n ${VM_SERIAL:-} ]]; then
	args+=(-serial "file:$VM_SERIAL")
else
	args+=(-serial mon:stdio)
fi
if [[ -n ${VM_UEFI:-} ]]; then
	for fw in /usr/share/edk2/ovmf/OVMF_CODE.fd /usr/share/OVMF/OVMF_CODE.fd /usr/share/qemu/OVMF.fd; do
		[[ -f $fw ]] && { args+=(-bios "$fw"); break; }
	done
fi

case ${1:-} in
install)
	iso=${2:?usage: iso/vm.sh install ISO}
	mkdir -p "$DIR"
	rm -f "$DISK"
	qemu-img create -q -f qcow2 "$DISK" 8G
	exec qemu-system-x86_64 "${args[@]}" -cdrom "$iso" -boot once=d -no-reboot
	;;
run)
	[[ -f $DISK ]] || { echo "no $DISK; run iso/vm.sh install ISO first" >&2; exit 1; }
	[[ -n ${VM_LAN:-} ]] || echo "GUI: https://127.0.0.1:$GUI_PORT/" >&2
	exec qemu-system-x86_64 "${args[@]}"
	;;
*)
	sed -n '5,38p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
