#!/bin/sh
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The first-boot setup on tty1 (portitor-firstboot.service): portitor-setup in
# a graphical terminal (foot) under a kiosk compositor (cage), for true colour,
# a real font and the mouse. Without a graphics device, cage, foot or a
# seat (seatd), unattended (firstboot.answers), or when the kiosk does not
# start, it runs on the text console as before. portitor-setup runs it too
# when started on a local text console (portitor setup at tty2, say),
# with its arguments.
#
# cage takes its keyboard layout from XKB_DEFAULT_* when it starts, so a
# layout chosen in the setup (exit code 75) starts the kiosk again with it,
# the setup then going on after its keyboard step (PORTITOR_KEYBOARD_SET).

setup=/usr/bin/portitor-setup
log=/var/log/portitor-setup.log

text() {
	unset PORTITOR_KIOSK
	# Not back here from portitor-setup.
	export PORTITOR_TEXT=1
	exec "$setup" "$@"
}

[ -f /etc/portitor/firstboot.answers ] && text "$@"
for c in cage foot; do
	command -v "$c" >/dev/null 2>&1 || text "$@"
done
ls /dev/dri/card* >/dev/null 2>&1 || text "$@"
# The seat: Debian's seatd package runs seatd.service, whose socket cage uses
# (seatd-launch would refuse to start a second); without it, seatd-launch.
if [ -S /run/seatd.sock ]; then
	export LIBSEAT_BACKEND=seatd
	seat=
elif command -v seatd-launch >/dev/null 2>&1; then
	seat="seatd-launch --"
else
	text "$@"
fi

export XDG_RUNTIME_DIR=/run/portitor-kiosk
mkdir -p -m 0700 "$XDG_RUNTIME_DIR"
rc=$XDG_RUNTIME_DIR/rc
# Software rendering: works on any KMS device, VMs' included, without Mesa's
# drivers; no hardware cursor (some virtual GPUs show none).
export WLR_RENDERER=pixman WLR_NO_HARDWARE_CURSORS=1 WLR_LIBINPUT_NO_DEVICES=1
export PORTITOR_KIOSK=1

while :; do
	XKBMODEL=pc105 XKBLAYOUT=us XKBVARIANT= XKBOPTIONS=
	[ -r /etc/default/keyboard ] && . /etc/default/keyboard
	export XKB_DEFAULT_MODEL="$XKBMODEL" XKB_DEFAULT_LAYOUT="$XKBLAYOUT" \
		XKB_DEFAULT_VARIANT="$XKBVARIANT" XKB_DEFAULT_OPTIONS="$XKBOPTIONS"
	rm -f "$rc"
	# The exit code through a file: cage's own is not the setup's. A message
	# the setup prints on failing would close with the terminal: kept until
	# Enter.
	# shellcheck disable=SC2086 # $seat is a command and its "--", or nothing.
	$seat cage -s -- foot --config=/usr/share/portitor/foot.ini \
		sh -c 'rc=$1; shift; "$0" "$@"; c=$?; echo $c >"$rc"
			if [ $c != 0 ] && [ $c != 75 ]; then printf "\nPress Enter to close. "; read x; fi' \
		"$setup" "$rc" "$@" >>"$log" 2>&1
	# The console as cage leaves it holds what was there before: cleared.
	[ -t 1 ] && printf '\033[H\033[2J'
	if [ ! -s "$rc" ]; then
		echo "portitor-setup-kiosk: the graphical console did not start; the text console instead" >>"$log"
		text "$@"
	fi
	code=$(cat "$rc")
	[ "$code" = 75 ] || exit "$code"
	export PORTITOR_KEYBOARD_SET=1
done
