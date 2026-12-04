#!/bin/sh
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

# Checks Portitor's hardening (dev/design-integrity.md, "Hardening
# decisions") on a running firewall, as root: the system as it runs, not
# the files. Exactly the chosen rules: it reports nothing else, and fails
# when one of them doesn't hold. Run by iso/test.sh and test-update.sh.
#
# Usage: hardening-test.sh <90-portitor-hardening.conf>
#   the sysctl file of the release being tested (its values are expected).

expected=${1:?usage: hardening-test.sh <90-portitor-hardening.conf>}
failed=0
ok() { echo "ok    $*"; }
bad() { echo "FAIL  $*"; failed=1; }

# Kernel and network settings, as running.
grep -vE '^\s*(#|;|$)' "$expected" | while IFS='=' read -r key value; do
	key=$(echo "$key" | tr -d ' ') value=$(echo "$value" | tr -d ' ')
	got=$(cat "/proc/sys/$(echo "$key" | tr . /)" 2>/dev/null)
	if [ "$got" = "$value" ]; then ok "sysctl $key = $value"; else echo "FAIL  sysctl $key = $value (found ${got:-nothing})"; echo x >>/tmp/hardening-failed.$$; fi
done
[ -e /tmp/hardening-failed.$$ ] && { failed=1; rm -f /tmp/hardening-failed.$$; }

# sshd as it runs (sshd -T: the effective settings).
t=$(sshd -T 2>/dev/null)
want() { if printf '%s\n' "$t" | grep -qxF "$1"; then ok "sshd $1"; else bad "sshd $1 (found: $(printf '%s\n' "$t" | grep "^${1%% *} " | head -n 1))"; fi; }
want "kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
want "ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com"
want "macs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com"
want "requiredrsasize 3072"
want "maxauthtries 4"
want "logingracetime 30"
want "loglevel VERBOSE"
want "x11forwarding no"
want "allowagentforwarding no"
want "allowtcpforwarding no"
want "permitrootlogin without-password"
if printf '%s\n' "$t" | grep -q '^hostkey .*ssh_host_rsa_key'; then bad "sshd offers no RSA host key"; else ok "sshd offers no RSA host key"; fi
# A client without post-quantum key exchange is refused.
if out=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	-o KexAlgorithms=curve25519-sha256 -o ConnectTimeout=5 nobody@127.0.0.1 true 2>&1) ||
	! printf '%s' "$out" | grep -qi 'no matching key exchange'; then
	bad "sshd refuses a key exchange without post-quantum (got: $out)"
else
	ok "sshd refuses a key exchange without post-quantum"
fi

# Protocols a firewall never uses can't be loaded.
for m in dccp rds tipc; do
	if modprobe -n -v "$m" 2>/dev/null | grep -q '^install /bin/false'; then ok "module $m blocked"; else bad "module $m blocked"; fi
done

# Permissions.
perm() { if [ "$(stat -c %a "$1" 2>/dev/null)" = "$2" ]; then ok "$1 mode $2"; else bad "$1 mode $2 (found $(stat -c %a "$1" 2>/dev/null))"; fi; }
perm /etc/ssh/sshd_config 600
perm /etc/sudoers.d 750

exit $failed
