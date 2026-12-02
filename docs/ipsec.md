<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# IPsec

Under **VPN → IPsec**, each virtual firewall can have IPsec tunnels (IKEv2) to
other firewalls, routers and cloud VPN gateways: another Portitor, Cisco,
Fortinet, Juniper, Palo Alto, pfSense/OPNsense, or the VPN gateways of AWS,
Azure and Google Cloud. A tunnel can also be a **remote access** server, for
users who log in with their password or a certificate (see
[Remote access](#remote-access)).

Every tunnel is **route-based**: it is an interface of kind **IPsec tunnel**
(`ipsec0`). What the routing table sends to the interface is encrypted to the
peer, and what the peer sends comes in on the interface. Nothing else is
touched: there is no policy-based IPsec that would catch traffic on its own.
Firewall rules, interface zones, NAT, VRFs, static routes, BGP, OSPF and BFD
treat the tunnel like any interface. Most vendors call this a route-based VPN or
a VTI.

## Getting started

1. Under **VPN → IPsec → IPsec tunnels**, **Add** a tunnel: its interface name
   (`ipsec0`), the **underlay** (the interface towards the peer, usually the
   WAN), the **peer**'s address or DNS name, and a **pre-shared key** of at least
   16 characters. The key button in the table makes a random one and shows it
   once, for the peer's side.
2. Give the tunnel **tunnel addresses** if you run a routing protocol over it,
   such as `169.254.20.1/30` with `169.254.20.2/30` on the peer (a cloud VPN
   gives you these).
3. Route the peer's networks to the tunnel: a static route to `ipsec0` under
   **Routing → Static routes**, or BGP/OSPF over the tunnel addresses.
4. Add **firewall rules** for what may pass: forward rules between `ipsec0` (or a
   zone holding it) and your LANs. The IKE and ESP packets to and from the peer
   are let in by automatic rules on the underlay.
5. Commit. A tunnel set to start **always** comes up within seconds; its state is
   on the **IPsec info** tab.

## Settings

- **Underlay**: the interface the encrypted packets leave and arrive by.
- **Peer**: the peer's address, or a DNS name, which is looked up when the
  tunnel is set up. With an address, the automatic rules let IKE and ESP in from
  that address only; with a name, from any address on the underlay.
- **Authentication**:
  - **Pre-shared key**: the same key on both ends. It is never shown again once
    saved; leave the field empty to keep it.
  - **Certificates**: this end's certificate (one of this virtual firewall's,
    under **Services → Certificates**), and the certificate authority that signed
    the peer's (one of the firewall's, under **Certificates → Authorities**; import
    a CA without its key if it isn't yours). Set the **peer's identity** to the
    subject of its certificate, such as `CN=peer.example.org`.
- **Peer's identity** and **Own identity**: the IKE identities each end presents.
  Empty: the addresses. A peer behind NAT, or one that identifies by name, needs
  them set.
- **Own address**: this end's address of the tunnel, when the underlay has
  several. Empty: the one the route towards the peer uses.
- **Start**: **Always** keeps the tunnel up from this end, and tries again until
  the peer answers. **On demand** sets it up when traffic is routed into it.
  **Passive** waits for the peer.
- **Own networks** and **Peer's networks** (traffic selectors): empty on both
  ends means everything, and the routes decide what goes through. A peer that is
  policy-based, or wants its networks named, needs them listed here; route the
  peer's networks to the tunnel all the same.
- **IKE proposals** and **ESP proposals**: the algorithms, in strongSwan's notation
  (`aes256gcm16-prfsha384-ecp384`, `aes256gcm16`). Empty: AES-GCM with elliptic
  curve key exchange, and AES-256 with SHA-256 and the 2048-bit MODP group for
  older peers. Both ends need at least one proposal in common.
- **IKE rekeying** and **IPsec rekeying**: how often new keys are made; empty:
  4 hours and 1 hour.
- **Dead peer detection**: how often a quiet peer is checked; empty: 30 s. A peer
  that doesn't answer is set up again (start always) or forgotten (passive).
- **Always UDP**: sends the encrypted packets in UDP (port 4500) even without
  NAT, for networks that drop ESP. With NAT between the ends this happens by
  itself.
- **MTU**: empty: 1400, which leaves room for IPsec's overhead. TCP connections
  through the tunnel get a smaller MSS with **MSS clamping** on the interface.

## Remote access

A tunnel in **Remote access** mode is a server for users' devices instead of a
tunnel to one peer. Each user who logs in gets an address of the tunnel's
prefix, and the networks you list.

1. Get a certificate for the server under **Services → Certificates**, for the
   name users connect to (`vpn.example.com`): clients check the server by it. A
   certificate from a public CA (ACME, Let's Encrypt) is trusted by every client
   as it is.
2. Under **VPN → IPsec → IPsec tunnels**, **Add** a tunnel with the mode
   **Remote access**: its interface (`ipsec1`), the **underlay** (the WAN), the
   **certificate**, and its address, the first of the prefix the clients get
   addresses from, such as `10.20.0.1/24` (and `fd00:20::1/64` for IPv6). Clients
   get the rest: `10.20.0.2` to `10.20.0.254`.
3. Choose how users log in, who may, and what they reach (**Networks**, or **All
   traffic through the tunnel**), and the **DNS servers** they get.
4. Add **firewall rules** from the tunnel's interface to what the users may reach;
   with all traffic through the tunnel, a NAT rule that masquerades its traffic out
   of the WAN.
5. Commit.

### Logins

- **Password logins**: users log in with their user name and password, as to the
  GUI: the firewall's own users, and the OpenLDAP and Active Directory servers of
  the [directory](directory.md). With **Two-factor code**, a user with two-factor
  login types the code from their authenticator app right after the password
  (`mypassword123456`). The strongSwan app (Android) and NetworkManager's
  strongSwan plugin (Linux) send the password with EAP-GTC; Windows with EAP-TTLS
  and PAP inside, in a TLS connection to the server's certificate. The built-in
  clients of macOS, iOS and Android do neither: use MS-CHAPv2 (Active Directory
  users) or a certificate there. With EAP-TTLS, the client's outer (anonymous) identity must
  be the user's name: a client set to send another one is refused.
- **MS-CHAPv2 for AD users** (with password logins): users of an Active
  Directory server of the directory may log in with their password from the
  clients built into Windows and Android too (EAP-MSCHAPv2), checked at the
  domain controller: the firewall never sees the password. It needs a
  **computer account** of the domain on the directory server (**Admin →
  Directory**): create one (`FW1`) in *Active Directory Users and Computers* or
  with `samba-tool computer create FW1`, set its password, and give the account
  (`FW1$`), its password and the domain's NetBIOS name there. Local users, and
  users two-factor login applies to, can't use MS-CHAPv2 (it has no room for a
  code): they log in with EAP-GTC or a certificate. A Samba domain controller
  needs `ntlm auth = mschapv2-and-ntlmv2-only` in its `smb.conf`.
- **Certificate logins**: users log in with a certificate made here, which every
  IKEv2 client takes; the client's identity (local ID) is the user's name. Choose the **Users' CA** (one of the firewall's, under
  **Certificates → Authorities**); then the ID card button in the table makes a
  user's certificate, downloaded as a `.p12` file, and shows its passphrase once.
  The certificate is kept nowhere: a user who is removed, or no longer may log in,
  can't log in with it.
- **Who may log in**: any user, or the members of a role (and of the directory
  groups mapped to it). A commit ends the sessions of users who no longer may.

### Clients

The download button in the table makes a **client profile** for password logins,
which sets the VPN up on the user's device: a PowerShell script for Windows
(EAP-TTLS; run it as the user, as an administrator when the server's CA isn't a
public one), a `.sswan` file for the strongSwan app, and, with MS-CHAPv2 on, a
`.mobileconfig` for macOS and iOS. A profile holds no password: the client asks
when connecting. Give it a user name to fill in, or leave it empty. For
certificate logins, the ID card button makes the user's certificate as a `.p12`
file, or as a `.sswan` or `.mobileconfig` profile with the certificate in it
(its passphrase asked when it is installed).


- **strongSwan app** (Android) and **NetworkManager** (Linux): server address,
  the type *IKEv2 EAP (Username/Password)*, or *IKEv2 Certificate* with the
  `.p12` file.
- **Windows**: the type *IKEv2*; for a password, *EAP-TTLS* with *Unencrypted
  password (PAP)* inside (any user), or *EAP-MSCHAPv2* (Active Directory users);
  or a certificate. EAP-TTLS needs the server's CA trusted, unless it is a public
  one.
- **Android's built-in client**: *IKEv2/IPSec MSCHAPv2* (Active Directory users),
  or a certificate.
- **macOS and iOS**: an IKEv2 VPN to the server's name: Active Directory users
  with their password (MS-CHAPv2, user authentication *Username*), or anyone with
  a certificate: install the `.mobileconfig` profile made with it; set up by hand,
  import the `.p12` file (and the server's CA if it isn't a public one), choose
  user authentication by certificate, and give the user's name as the local ID.

## The info tab

The **IPsec info** tab lists the tunnels that are up, and the users logged in to
a remote-access tunnel with their addresses: the peer, how long the tunnel has
been up, its traffic, its IPsec SAs and their networks, and the
algorithms in use. A tunnel that isn't listed is down: check the peer's address,
identities, key or certificates, and proposals, and the logs of the IPsec
service. The same state is `info from state / state ipsec` in the [CLI](cli.md), and in
SNMP.

The unplug button on a row ends that tunnel, or that user's session: the user may
connect again (to keep them out, remove them or take them out of the role, and
commit). The reset button in the tunnels' table ends all of a tunnel's SAs; a
tunnel that starts always is set up again at once. In the CLI: `tools vpn ipsec
ipsec0 reset`, with `user alice` for one user.

## Firewall clusters

Both firewalls of a [cluster](cluster.md) have the tunnel; only the active one
can reach the peer. After a switchover the newly active firewall, which has the
same addresses, sets up the tunnels that start **always** at once, and the peer
replaces the old tunnel with the new one: they are down for a few seconds. A
tunnel that starts **on demand** comes up with the first traffic. A **passive**
tunnel, and remote-access users, wait for the peer or the client to notice the
old tunnel is gone (dead peer detection, 30 s by default) and connect again.

## Several virtual firewalls

Each virtual firewall has its own IPsec service, apart from the others: its
tunnels, keys and certificates are its own.
