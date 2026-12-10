#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

# Two-container lab for trying a real apply (see DEV.md, "Lab"). Rootless
# podman, systemd inside each container:
#
#   fwlab-fw    portitor-agent as root, not dry-run, and portitor-config (the
#               configuration, GUI on 192.168.1.1:8444). eth0 WAN (DHCP from
#               mgmt), eth1 LAN 192.168.1.1/24, eth2 guest.
#   fwlab-mgmt  portitor-manager, the portal, on lan0 192.168.1.2, published on
#               http://127.0.0.1:$LAB_WEB_PORT (the firewall at /fw/fw/). Also
#               the ISP: DHCP and NAT on wan0 198.51.100.1/24.
#
#   dev/lab/lab.sh up        build images and binaries, start, install
#   dev/lab/lab.sh install   rebuild binaries and reinstall (after code changes)
#   dev/lab/lab.sh seed      the dev/seed.sh network (login admin / portitor-lab)
#   dev/lab/lab.sh deploy    apply and confirm
#   dev/lab/lab.sh client    throwaway shell on the LAN that got a DHCP lease
#   dev/lab/lab.sh shell fw|mgmt
#   dev/lab/lab.sh logs  fw|mgmt
#   dev/lab/lab.sh down      remove containers and networks
#   dev/lab/lab.sh clean     down, and remove the images
set -euo pipefail

cd "$(dirname "$0")/../.."
LAB=dev/lab
RT=podman
# LAB_PREFIX names the containers and networks, so a second lab can run beside one.
PREFIX=${LAB_PREFIX:-fwlab}
WEB_PORT=${LAB_WEB_PORT:-28080}
URL=http://127.0.0.1:$WEB_PORT/fw/fw
# The lab's admin on portitor-config and on the portal (10+ characters, as
# portitor-config requires; the users are in the configuration, not the database).
ADMIN_PASS=portitor-lab
PORTAL=http://127.0.0.1:$WEB_PORT

NETWORKS=(wan lan guest)

log() { printf '\033[1m==> %s\033[0m\n' "$*"; }
ex() { $RT exec "$PREFIX-$1" "${@:2}"; }

cmd_image() {
	log "building images"
	$RT build -q --target fw -t "$PREFIX-fw" $LAB >/dev/null
	$RT build -q --target mgmt -t "$PREFIX-mgmt" $LAB >/dev/null
}

cmd_networks() {
	# No IPAM: the agent (and mgmt's portitor-lab-net.service) own the
	# addresses, as they would on real hardware.
	for n in "${NETWORKS[@]}"; do
		$RT network exists "$PREFIX-$n" ||
			$RT network create --internal --ipam-driver none "$PREFIX-$n" >/dev/null
	done
}

run() { # name args...
	if $RT container exists "$PREFIX-$1"; then
		$RT start "$PREFIX-$1" >/dev/null
		return
	fi
	# --privileged is scoped to the rootless user namespace: enough for
	# netns, nftables and sysctls in the container's own network namespace.
	$RT run -d --name "$PREFIX-$1" --hostname "$1" --privileged --systemd=always "${@:2}" "$PREFIX-$1" >/dev/null
}

cmd_start() {
	cmd_networks
	log "starting containers"
	run mgmt --network podman:interface_name=eth0 \
		--network "$PREFIX-wan:interface_name=wan0" --network "$PREFIX-lan:interface_name=lan0" \
		--sysctl net.ipv4.ip_forward=1 -p "127.0.0.1:$WEB_PORT:8080"
	run fw --network "$PREFIX-wan:interface_name=eth0" --network "$PREFIX-lan:interface_name=eth1" \
		--network "$PREFIX-guest:interface_name=eth2"
	for c in mgmt fw; do
		# "degraded" is fine: some units don't make sense in a container.
		ex $c systemctl is-system-running --wait >/dev/null || true
	done
}

cmd_install() {
	log "building binaries"
	CGO_ENABLED=0 make -s release >/dev/null

	log "installing portitor-agent on fw"
	$RT cp build/portitor-agent "$PREFIX-fw:/usr/bin/portitor-agent"
	for u in portitor-agent.service portitor-named@.service portitor-dhcpd@.service portitor-frr@.service portitor-chrony@.service portitor-snmpd@.service portitor-openvpn@.service portitor-openvpn-udp@.service portitor-openvpn-tcp@.service portitor-suricata@.service portitor-suricata-app@.service portitor-strongswan@.service; do
		$RT cp "deploy/systemd/$u" "$PREFIX-fw:/etc/systemd/system/$u"
	done
	ex fw sh -c 'test -e /etc/portitor/agent.token ||
		portitor-agent init --host 192.168.1.1 >/dev/null'
	ex fw systemctl daemon-reload
	ex fw systemctl enable portitor-agent.service
	ex fw systemctl restart portitor-agent.service

	log "installing portitor-config on fw"
	$RT cp build/portitor-manager "$PREFIX-fw:/usr/bin/portitor-manager"
	ex fw ln -sfn portitor-manager /usr/bin/portitor-config
	$RT cp deploy/systemd/portitor-config.service "$PREFIX-fw:/etc/systemd/system/portitor-config.service"
	ex fw sh -c 'test -e /etc/portitor/config.crt ||
		{ openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
			-subj /CN=portitor-config -keyout /etc/portitor/config.key -out /etc/portitor/config.crt 2>/dev/null &&
		chgrp portitor /etc/portitor/config.key /etc/portitor/config.crt && chmod 0640 /etc/portitor/config.key; }'
	ex fw install -d -o portitor -g portitor -m 0700 /var/lib/portitor-config
	ex fw runuser -u portitor -- portitor-config migrate
	if ! ex fw test -e /var/lib/portitor-config/.lab; then
		printf '%s\n' "$ADMIN_PASS" | $RT exec -i "$PREFIX-fw" runuser -u portitor -- portitor-config createadmin admin >/dev/null
		ex fw sh -c 'fp=$(openssl x509 -in /etc/portitor/agent.crt -outform DER | sha256sum | cut -d" " -f1)
			runuser -u portitor -- portitor-config set-agent --url https://192.168.1.1:8443 --token-file - --fingerprint "$fp" </etc/portitor/agent.token
			touch /var/lib/portitor-config/.lab'
	fi
	ex fw systemctl daemon-reload
	ex fw systemctl enable portitor-config.service
	ex fw systemctl restart portitor-config.service

	log "installing portitor-manager on mgmt"
	$RT cp build/portitor-manager "$PREFIX-mgmt:/usr/bin/portitor-manager"
	$RT cp deploy/systemd/portitor-manager.service "$PREFIX-mgmt:/etc/systemd/system/portitor-manager.service"
	local fp
	fp=$(ex fw runuser -u portitor -- portitor-config fingerprint)
	ex mgmt sed -i "s/fingerprint: .*/fingerprint: $fp/" /etc/portitor/manager.yaml
	ex mgmt systemctl daemon-reload
	ex mgmt systemctl enable portitor-manager.service
	# The portal has users of its own; everything but its login page waits for one.
	ex mgmt install -d -o portitor -g portitor -m 0750 /var/lib/portitor-manager
	printf '%s\n' "$ADMIN_PASS" | $RT exec -i "$PREFIX-mgmt" runuser -u portitor -- portitor-manager -f /etc/portitor/manager.yaml createadmin admin >/dev/null
	ex mgmt systemctl restart portitor-manager.service
	until curl -fso /dev/null "$PORTAL/"; do sleep 1; done
	log "GUI on $URL (admin / $ADMIN_PASS, on the portal and the firewall)"
}

cmd_up() {
	cmd_image
	cmd_start
	cmd_install
}

cmd_seed() {
	log "seeding"
	PORTAL_URL=$PORTAL PORTAL_USER=admin PORTAL_PASS=$ADMIN_PASS \
		AGENT_URL=https://192.168.1.1:8443 \
		AGENT_TOKEN=$(ex fw cat /etc/portitor/agent.token) \
		AGENT_FINGERPRINT=$(ex fw cat /etc/portitor/agent.crt | openssl x509 -outform DER | sha256sum | cut -d' ' -f1) \
		dev/seed.sh "$URL" admin "$ADMIN_PASS"
}

cmd_deploy() {
	local jar
	jar=$(mktemp)
	# shellcheck disable=SC2064
	trap "rm -f '$jar'" RETURN
	req() { curl -sS --fail-with-body -b "$jar" -c "$jar" -X POST -H 'Content-Type: application/json' "$URL/api$1" -d "$2"; echo; }
	curl -sS --fail-with-body -c "$jar" -H 'Content-Type: application/json' "$PORTAL/portal/v1/login" \
		-d "{\"user\":\"admin\",\"password\":\"$ADMIN_PASS\"}" >/dev/null
	req /login "{\"username\":\"admin\",\"password\":\"$ADMIN_PASS\"}" >/dev/null
	log "apply"
	local res
	res=$(req /deploy/apply '{}') || { echo "$res"; return 1; }
	echo "$res" | grep -o '"log":"[^"]*' | head -1 | cut -d'"' -f4- | sed 's/\\n/\n/g'
	# The first apply has nothing to roll back to, so nothing to confirm.
	if [[ $res == *'"status":"pending"'* ]]; then
		log "confirm"
		req /deploy/confirm '{}'
	fi
}

cmd_client() {
	# Stands in for a LAN host: DHCP from the firewall's DHCP server, then a shell.
	$RT run --rm -it --cap-add NET_ADMIN,NET_RAW --network "$PREFIX-lan:interface_name=eth0" \
		docker.io/library/alpine sh -c 'udhcpc -i eth0 -q && ip addr show eth0 && exec sh'
}

cmd_shell() { $RT exec -it "$PREFIX-${1:?fw or mgmt}" bash; }

cmd_logs() {
	case ${1:?fw or mgmt} in
	fw) ex fw journalctl -f -u portitor-agent -u portitor-config -u 'portitor-named@*' -u 'portitor-dhcpd@*' -u 'portitor-frr@*' -u 'portitor-chrony@*' -u 'portitor-snmpd@*' -u 'portitor-suricata@*' -u 'portitor-suricata-app@*' -u 'portitor-strongswan@*' -u 'portitor-openvpn-*' -u 'openvpn-server@*' -u named -u frr -u chrony -u snmpd ;;
	mgmt) ex mgmt journalctl -f -u portitor-manager -u dnsmasq ;;
	*) echo "fw or mgmt" >&2; exit 2 ;;
	esac
}

cmd_down() {
	log "removing containers and networks"
	$RT rm -f -t 5 "$PREFIX-fw" "$PREFIX-mgmt" >/dev/null 2>&1 || true
	for n in "${NETWORKS[@]}"; do
		$RT network rm -f "$PREFIX-$n" >/dev/null 2>&1 || true
	done
}

cmd_clean() {
	cmd_down
	log "removing images"
	$RT rmi -f "$PREFIX-fw" "$PREFIX-mgmt" >/dev/null 2>&1 || true
}

cmd=${1:-}
case $cmd in
up | image | start | install | seed | deploy | client | shell | logs | down | clean) shift; "cmd_$cmd" "$@" ;;
*) sed -n '2,/^set -e/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 2 ;;
esac
