<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# OpenVPN

Under **VPN → OpenVPN**, each virtual firewall can run
[OpenVPN](https://openvpn.net/) servers for remote users: one is usual, and
several are possible, each with its own port, tunnel addresses, certificate and
users (for example staff and contractors).

- Login with user name and password, over IPv4 or IPv6.
- Any client works: OpenVPN Connect, OpenVPN GUI, Tunnelblick, NetworkManager,
  `openvpn`.
- Passwords are checked like GUI logins: local users and the
  [directory](directory.md) servers.
- No client certificates: all users get the same config.

Each server is an interface of kind **OpenVPN server** (`ovpn0`, `ovpn1`, ...):
firewall rules, interface zones, NAT, DNS and the other services treat it like
any interface. Two servers can't listen on the same port and protocol, unless
they listen on different interfaces.

Changing a server's settings restarts
that server, which disconnects its clients for a moment (they reconnect by
themselves); the other servers keep running. Changing who may log in restarts
nothing.

## Getting started

1. Get a certificate for the server under **Services → Certificates**: an ACME
   certificate (Let's Encrypt) for the name clients connect to, e.g.
   `vpn.example.com`, or an imported or generated one. Clients check the server
   by the certificate's **common name**.
2. Under **VPN → OpenVPN → OpenVPN config**, click **New remote-access VPN**.
   The dialog suggests a name (`ovpn0`), a free port (1194) and free tunnel
   prefixes (`10.8.0.1/24`, and `10.9.0.1/24` for the TCP clients). Choose the
   certificate, the name clients connect to, and what they reach (all their
   traffic, or some networks). The server is created enabled if it has a
   certificate. **New VPN (blank)** adds a disabled server with those defaults
   instead, to fill in on the form.
3. On the form, set the **listen interface** (the WAN), add an IPv6 tunnel
   address if you like (`fd00:8::1/64`), and choose who may log in. With several
   servers, pick the one to show in the **Server** list.
4. Add **firewall rules** for what the clients may reach: forward rules from
   `ovpn0` (or a zone holding it) to the LANs. With **All traffic through the
   tunnel**, add a NAT rule that masquerades `ovpn0`'s traffic out of the WAN.
5. Commit, and download the **Client config** from the Info tab.

## Settings

- **Mode**:
    - **Adaptive** (default): UDP and TCP on the same port. Clients try UDP, and fall
    back to TCP where it's blocked (hotels, guest networks).
    - UDP and TCP clients get separate prefixes (**UDP/TCP tunnel addresses**).
    - TCP clients use a second device, `ovt-ovpn0`. Rules naming `ovpn0` cover it.
  - **UDP only** or **TCP only**: one process, one tunnel.
- **Tunnel addresses** (**UDP tunnel addresses** in adaptive mode): the firewall's
  address in the tunnel, IPv4 and/or IPv6 with prefix length. Clients get the rest.
  - IPv4: /16 to /30.
  - IPv6: /64 is usual; at most /112 (/111 without IPv4).
- **TCP tunnel addresses** (adaptive mode only): the same for the TCP clients'
  tunnel, in prefixes of their own, apart from the UDP tunnel's: `10.9.0.1/24`,
  `fd00:9::1/64`.
- **Port**: 1194 by default. It is opened automatically in the firewall (auto
  rule `openvpn ovpn0`) for UDP and TCP, on the listen interface only when one is
  set. Port 443/TCP gets through the strictest networks.
- **Listen interface**: where clients come in, usually the WAN. Empty: any
  interface.
- **Certificate**: the server's. An ACME certificate is renewed by the firewall,
  and OpenVPN restarts with the new one within a minute. Until the certificate is
  there, OpenVPN keeps restarting (shown as failed under Status).
- **Public host**: the name or address in the client config; empty: the
  certificate's common name.

### Logins

Users log in as to the GUI ([Directory](directory.md)):

- local users: checked here
- directory users and unknown users: checked at the directory servers, in order
- new users are added to Users within 30 s, with no global role

- **Required role**: only its members (and mapped directory groups, **Admin →
  Directory → Authorization**) may log in.
  - E.g. make a role "VPN users", or map a directory group to it.
  - VPN-only users get global role **none** (no GUI access).
  - No required role: every directory user may log in.
  - Role deleted: nobody logs in until another is chosen.
  - On a virtual firewall managed by a non-global admin, it is always that virtual
    firewall's role.

The firewall checks each password itself: no password is written to a file. A
refused login is answered after two seconds, and logged in the firewall's log with
the user name and the client's address.

- **Two-factor code**: asks for a code from the user's authenticator app after
  the password, the same TOTP code as for the GUI (set up under **My settings →
  Two-factor login**). Recovery codes are for the GUI only.
  - **Off** (the default): the password alone.
  - **For the users with two-factor login on**: they must give a code; the
    others log in with the password alone (their client still shows the code
    field: they leave it empty).
  - **Required**: everyone gives a code, and a user without two-factor login is
    refused, a directory user too until they have set it up in the GUI.

  The client then asks for the code with the password. Give users the new config.
  - Supported: OpenVPN Connect, OpenVPN GUI, Tunnelblick, Viscosity, `openvpn`.
    Check NetworkManager's plugin version first.
  - A code is valid once. The session then renews with a token, without asking again.
  - Turning two-factor on or off for a user takes effect at the next commit.

When a local user may no longer log in (removed from the role, deleted), or a
directory server they logged in through is removed, their sessions end when the
change is committed.

### Clients

- **Routes**: the networks pushed to the clients, reached through the tunnel.
- **All traffic through the tunnel**: pushes the default route, IPv4 and IPv6
  (or blocks IPv6 on the client when the tunnel has no IPv6 address).
- **DNS servers** and **DNS domain**: pushed to the clients. Empty: the
  interface's own addresses when the virtual firewall's DNS server answers on
  it (**DNS listen** under Interfaces).
- **Client to client**: clients reach each other inside OpenVPN, without passing
  the firewall rules. Off, their traffic to each other goes through the rules.

## Client config

**Client config** (Info tab): the `.ovpn` file to download or copy.

- Holds the server, its CA, and the **tls-crypt key**.
- Without the key nobody can start a handshake, so port scans get no answer. Give
  the file to your users only.
- No password inside: the client asks for it (and the two-factor code).

The CA is the root of the certificate's chain: the system CA that signed an ACME
certificate (ISRG Root X1 for Let's Encrypt), or the certificate itself when it
is self-signed. Commit first, and wait for an ACME certificate to be issued.

## Status

The **OpenVPN info** tab shows each OpenVPN process (UDP, TCP) and the connected clients:
user, address, tunnel addresses, traffic, and what checked the password (`local`
or the directory server's name).

## Firewall clusters

Both firewalls of a cluster run the server, with the same tunnel addresses: only the
active firewall has clients. After a failover the clients reconnect to the other
firewall, log in again, and find the same server address, gateway and DNS server.
