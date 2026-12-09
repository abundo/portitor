<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# IPsec

Under **VPN → IPsec**, each virtual firewall can have IPsec tunnels (IKEv2) to:

- another Portitor
- Cisco, Fortinet, Juniper, Palo Alto, pfSense/OPNsense
- AWS, Azure and Google Cloud VPN gateways

A tunnel can also be a **remote access** server for users with a password or
certificate (see [Remote access](#remote-access)).

Every tunnel is **route-based** (a VTI): an interface of kind **IPsec tunnel**
(`ipsec0`).

- Traffic routed to the interface is encrypted to the peer.
- Traffic from the peer comes in on the interface.
- Nothing else is caught: there is no policy-based IPsec.
- Rules, zones, NAT, VRFs, routes, BGP, OSPF and BFD treat it like any interface.

## Getting started

1. Under **VPN → IPsec → IPsec tunnels**, **Add** a tunnel:
   - interface name (`ipsec0`)
   - **underlay**: the interface towards the peer, usually the WAN
   - **peer**: address or DNS name
   - **pre-shared key**: at least 16 characters. The key button makes a random one
     and shows it once.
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
    - **Certificates**:
    - this end's certificate (from **Services → Certificates**)
    - the CA that signed the peer's (**Certificates → Authorities**; import it
      without its key if it isn't yours)
    - **peer's identity**: its certificate subject, e.g. `CN=peer.example.org`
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
2. Under **VPN → IPsec → IPsec tunnels**, **Add** a tunnel, mode **Remote access**:
   - interface (`ipsec1`), **underlay** (the WAN), **certificate**
   - address: the first of the client prefix, e.g. `10.20.0.1/24` (and
     `fd00:20::1/64`). Clients get the rest.
3. Choose how users log in, who may, and what they reach (**Networks**, or **All
   traffic through the tunnel**), and the **DNS servers** they get.
4. Add **firewall rules** from the tunnel's interface to what the users may reach;
   with all traffic through the tunnel, a NAT rule that masquerades its traffic out
   of the WAN.
5. Commit.

### Logins

- **Password logins**: same login as the GUI (local users and the
  [directory](directory.md)).
  - With **Two-factor code**, the code goes right after the password
    (`mypassword123456`).
  - strongSwan app (Android) and NetworkManager (Linux): EAP-GTC.
  - Windows: EAP-TTLS. The outer identity must be the user's name.
  - Built-in macOS, iOS and Android clients: use MS-CHAPv2 (AD users) or a
    certificate.
- **MS-CHAPv2 for AD users**: lets AD users log in from built-in Windows and Android
  clients. The domain controller checks the password; the firewall never sees it.
  1. Create a computer account (`FW1`) in *Active Directory Users and Computers*, or
     `samba-tool computer create FW1`, and set its password.
  2. Under **Admin → Directory**, give the account (`FW1$`), its password and the
     domain's NetBIOS name.
  3. Samba DCs need `ntlm auth = mschapv2-and-ntlmv2-only` in `smb.conf`.

  Local users and two-factor users can't use MS-CHAPv2.
- **Certificate logins**: works with every IKEv2 client. The local ID is the user's
  name.
  1. Choose the **Users' CA** (**Certificates → Authorities**).
  2. The ID card button makes a user's `.p12` and shows its passphrase once.

  A removed user can no longer log in with their certificate.
- **Who may log in**: any user, or the members of a role (and of the directory
  groups mapped to it). A commit ends the sessions of users who no longer may.

### Clients

The download button makes a **client profile** for password logins:

- Windows: a PowerShell script (EAP-TTLS). Run it as the user; as an administrator
  when the CA isn't public.
- strongSwan app: a `.sswan` file.
- macOS and iOS: a `.mobileconfig` (needs MS-CHAPv2 on).

A profile holds no password. Optionally give a user name to fill in.

For certificate logins, the ID card button makes the user's certificate: a `.p12`, or
a `.sswan` or `.mobileconfig` with it inside. Its passphrase is asked on install.


- **strongSwan app** (Android) and **NetworkManager** (Linux): server address,
  the type *IKEv2 EAP (Username/Password)*, or *IKEv2 Certificate* with the
  `.p12` file.
- **Windows**: the type *IKEv2*; for a password, *EAP-TTLS* with *Unencrypted
  password (PAP)* inside (any user), or *EAP-MSCHAPv2* (Active Directory users);
  or a certificate. EAP-TTLS needs the server's CA trusted, unless it is a public
  one.
- **Android's built-in client**: *IKEv2/IPSec MSCHAPv2* (Active Directory users),
  or a certificate.
- **macOS and iOS**: IKEv2 VPN to the server's name.
  - AD users: password (MS-CHAPv2, authentication *Username*).
  - Certificate: install the `.mobileconfig`. By hand: import the `.p12` (and the
    CA if not public), choose certificate authentication, local ID = user name.

## The info tab

The **IPsec info** tab lists tunnels that are up and logged-in remote users: peer,
uptime, traffic, SAs and their networks, algorithms. Also in the [CLI](cli.md)
(`info from state / state ipsec`) and SNMP.

A tunnel not listed is down. Check:

- the peer's address
- identities, key or certificates
- proposals
- the IPsec service's log

- **Unplug** (on a row): ends that tunnel or user session. The user may reconnect; to
  keep them out, remove them from the role and commit.
- **Reset** (tunnels table): ends all of a tunnel's SAs. A tunnel that starts
  *always* comes back at once.
- CLI: `tools vpn ipsec ipsec0 reset`, add `user alice` for one user.

## Firewall clusters

Both firewalls of a [cluster](cluster.md) have the tunnel; only the active one
reaches the peer. After a switchover:

- *always*: set up at once. Down for a few seconds.
- *on demand*: comes up with the first traffic.
- *passive* and remote users: reconnect once the peer notices (dead peer detection,
  30 s by default).

## Several virtual firewalls

Each virtual firewall has its own IPsec service, apart from the others: its
tunnels, keys and certificates are its own.
