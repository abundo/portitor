<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Hardening

A Portitor firewall is hardened when it is installed, and every update applies
the hardening again, so firewalls installed before get it too. Nothing needs to
be set up. Each release is tested against exactly these settings; a change to
them shows in the release notes.

The choices come from checking a fresh installation with Lynis and OpenSCAP
(ANSSI-BP-028, intermediary level) and keeping what fits a firewall. What was
left out, and why, is below.

## SSH

- **Key exchange: post-quantum only** (ML-KEM and sntrup761, each combined with
  X25519). This protects recorded SSH sessions against decryption by a future
  quantum computer. Clients need OpenSSH 8.5 or later or PuTTY 0.78 or later;
  older clients can't connect.
- **Ciphers**: ChaCha20-Poly1305 and AES-GCM only.
- **Host keys**: Ed25519 and ECDSA. The RSA host key is no longer offered; a
  client that had pinned it asks to accept the other key once.
- **User keys**: RSA keys must have at least 3072 bits; Ed25519 and ECDSA keys
  are accepted.
- **Logins**: root only with a key, never with a password; at most 4 attempts
  per connection, 30 seconds to log in; key fingerprints are logged.
- **No forwarding** of ports, the SSH agent or X11.

The firewall's own CLI and NETCONF server (Admin → Settings, SSH) prefers
ML-KEM as well, but still accepts X25519 alone for older clients.

## Kernel

- Kernel addresses, the kernel log, tracing other processes, BPF and
  performance counters are for root only.
- The SysRq key and line discipline autoloading are off.
- Links, FIFOs and files in shared directories can't be used to trick other
  users' programs; setuid programs don't write core dumps.
- DCCP, RDS and TIPC, network protocols a firewall never uses, can't be loaded.

## Network

On the firewall's host: no ICMP redirects accepted or sent, no source-routed
packets, SYN cookies, and TCP's protection against TIME-WAIT assassination.
Forwarding, reverse path filtering, ARP and router advertisements are set by
Portitor per interface, from the configuration.

## Left out on purpose

- **Separate partitions** for /var, /tmp, /home: the installer's layout stays
  simple; Portitor's data is in /var.
- **A boot loader password**: whoever is at the console can boot another
  system anyway; protect the hardware.
- **Password rules and account lockout** for console users: locking out the
  only administrator at the console is worse than the risk.
- **auditd and AIDE**: Portitor's [file integrity](integrity.md) checks cover
  what matters on a firewall, with far fewer false alarms.
- **Kernel boot options** for CPU mitigations and memory poisoning: the kernel
  already mitigates by default; poisoning costs throughput.
- **Removing compilers**: they build the NAT64 kernel module after a kernel
  upgrade.
- **Dropping gratuitous ARP**: a firewall cluster's takeover relies on it.
