<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Design: IPsec (route-based, strongSwan)

Status: all decisions (D1-D7) made 2026-12-02 (see "Decisions" at the end).
Phases 0 and 1 (site-to-site) built 2026-12-02 and applied in `dev/lab` (the host
and a virtual firewall, PSK, against a strongSwan peer): see "As built (phases 0
and 1)", which overrides the sections before it where they differ. The kernel and
strongSwan side was tested before in rootless podman containers (see "Lab
results"). Still marked *(verify)*: what the operating systems' own clients do,
and the behaviour behind a closed HA gate. Phase 2 (remote access: EAP-GTC and
user certificates) built 2026-12-02 and tested in `dev/lab` with a strongSwan
client (see "As built (phase 2)"). Phase 3 (EAP-MSCHAPv2 at Active Directory)
built 2026-12-02 and tested against a Samba AD domain controller (see "As built
(phase 3)"). Phase 4 not built.

## Goal

IPsec as one more VPN, in two forms on the same code:

- **Site-to-site:** IKEv2 (IKEv1 optional) to a peer firewall such as Cisco,
  Fortinet, Juniper, Palo Alto, another Portitor or a cloud VPN gateway, with PSK or
  certificate authentication.
- **Remote access:** IKEv2 clients (the operating systems' own clients and the
  strongSwan app) logging in as portitor-config's users, either local (bcrypt
  password) or directory (LDAP/AD bind), with an optional TOTP code, a required
  role and per-user certificates. This works the way OpenVPN's logins already do.

Both are **route-based** (device mode): an IPsec tunnel is an interface. Traffic
the routing table sends to the interface is encrypted, and decrypted traffic comes
in on it. Nothing takes over the forwarding path the way policy-mode IPsec does.

Not goals: policy-mode IPsec, L2TP/IPsec, IKEv1 remote access (XAuth), and
syncing SAs between HA hosts (see HA).

## Why route-based fits

The kernel's XFRM interfaces (`ip link add <name> type xfrm dev <underlay>
if_id <n>`, Linux 4.19+, so every supported Debian has them) bind the IPsec
policies to a device through the `if_id`. A policy with `if_id` *n* only applies to
packets routed out of the device with *n*, and an inbound SA with *n* delivers its
decrypted packets on that device. As a result:

- **Rules match interfaces by name.** `iifname`/`oifname ipsec0`, zones,
  `MatchInterfaces`, NAT, shaping, MSS clamping and RPF all work unchanged. The
  forward chain sees cleartext on the IPsec interface and ESP on the underlay.
- **Routing decides what goes through the tunnel:** static routes, BGP, OSPF,
  IS-IS, BFD and policy routes, in a VRF too (the device is enslaved like any
  other).
- **Wide traffic selectors** (`0.0.0.0/0`, `::/0`) are the norm, so a peer that
  wants narrow ones is the exception (see Interop).
- **Each namespace has its own XFRM state and policies,** so instances are as
  isolated as their WireGuard interfaces.

Policy mode would need the ruleset and the router to know about policies the
kernel applies after routing, with special cases in render, the auto rules and the
connections view. That is the kind of workaround AGENTS.md rules out.

## Model

### The interface

The new interface kind is `ipsec` (`yang/portitor-interfaces.yang`, the kind's
enumeration). Its common leaves are the interface's: name, addresses (the tunnel's
own, often a /30, /31 or /127 for routing protocols; may be empty for an
unnumbered tunnel), MTU (default 1400: ESP over UDP with AES-GCM costs
about 73 bytes), VRF, MSS clamping, RPF, and enabled.

It is like WireGuard and OpenVPN in being an interface whose VPN settings sit in
`vpn ipsec <interface>` (the grouping `vpn-lists`, which the comment there already
reserves for IPsec). One interface is one tunnel: one IKE SA with its child SAs,
to one peer, or, in remote access, a server for many clients.

### `vpn ipsec <interface>`

```
vpn ipsec ipsec0 {
    mode site-to-site | remote-access       (default site-to-site)
    underlay <interface>                    the device the xfrm interface sits on (leafref, required)
    local-address <ip>                      optional; default the underlay's address towards the peer
    local-id <string>                       IKE identity; default the local address
    ike-version 2 | 1                       (default 2; 1 only site-to-site)
    proposals { ike [...]; esp [...] }      strongSwan proposal strings, checked by a pattern; defaults below
    lifetime { ike <s>; child <s> }         rekey times
    dpd { delay <s>; action restart|clear } (default 30 s, restart)
    nat-traversal force|auto                (default auto: UDP 4500 encapsulation when NAT is detected)

    // site-to-site
    peer {
        address <ip|name>                   the peer's endpoint; a name is resolved by the agent, like WireGuard's endpoints
        remote-id <string>                  default the peer's address
        auth psk | certificate
        psk <string>                        px:secret
        certificate <instance cert>         ours (leafref), for auth certificate
        ca <certificate-authority|cert>     the peer's CA we trust (leafref), for auth certificate
        local-ts [cidr...]                  default 0.0.0.0/0 and ::/0
        remote-ts [cidr...]                 default 0.0.0.0/0 and ::/0
        start on-demand|always|passive      (default always: initiate and keep up)
    }

    // remote access
    server {
        certificate <instance cert>         the server's (leafref, required): clients check it
        auth [ password, certificate ]      which client logins are offered (leaf-list)
        client-ca <certificate-authority>   for certificate logins (leafref)
        pool [cidr...]                      the clients' virtual addresses (one IPv4, one IPv6 at most)
        dns [ip...], dns-domain <name>
        routes [cidr...]                    split tunnel; empty and redirect-gateway: everything
        redirect-gateway <bool>
        require-role <bool>, role <role>    as OpenVPN's
        two-factor <bool>                   as OpenVPN's: a TOTP code with the password
        host <name>                         the name clients connect to (for the client profiles)
    }
}
```

The default proposals are strongSwan's own modern set, `aes256gcm16-prfsha384-
ecp384`, `aes128gcm16-prfsha256-x25519` (strongSwan spells the PRF `prfsha384`:
`prf-sha384` is refused) and the like, with a "compatible"
preset that adds AES-CBC/SHA-256/MODP-2048 for older peers. The GUI picks a preset
and the CLI takes strings.

Every name in it is a leafref (underlay, certificates, CA, role), so a rename
follows and a delete of a referenced one is refused. A host name in `peer address`
stays a name, resolved on the agent: it is an endpoint, not an address object,
like WireGuard's.

### fwconfig

The new fields follow `fwconfig.OpenVPN`:

- `Interface.IPsec *IPsec` holding the settings above, the PSK tagged
  `secret:"true"` so `Document.Redacted` masks it.
- `IPsec.IfID` (uint32), derived from the instance's interfaces' order and unique
  in the instance, like the policy routes' tables. Not configured.
- Remote access reuses OpenVPN's `Users`, `Directory` and `RoleGroups` in the
  document. They move from `OpenVPN` to `Instance` (`Instance.VPNUsers`) when an
  IPsec server needs them too: one copy per instance, not per VPN. This is a
  refactor of a few lines in the builder and `fwconfig/openvpn.go`, done first.

`Validate()` checks the following: names by regex; the proposals by a strict
pattern (they reach `swanctl.conf`); identities without quotes or control
characters (an identity becomes a quoted string, and `render` escapes it); the
underlay exists and isn't another IPsec interface; selectors are CIDRs; a pool
doesn't overlap the instance's interfaces' prefixes; certificates and CA are
there; and the IfIDs are unique.

## Render

`render/ipsec.go` writes, per instance with an IPsec interface:

- `swanctl.conf` (a `Secret` file: PSKs and the RADIUS secret, see
  Authentication; `Bundle.Redacted` masks it) with one `connections` entry per
  interface: `if_id_in = if_id_out = <IfID>`, `local_ts`/`remote_ts`, proposals,
  DPD, `start_action`. A remote-access entry has `pools` and the EAP settings.
  The certificates are referred to by path in `Paths.CertificateDir`, never copied
  into the file.
- `strongswan.conf` for that instance: `install_routes = no` and
  `install_virtual_ip = no` (the agent owns routes and addresses), the plugins
  loaded (`eap-radius` for remote access), the VICI socket in
  `<run_dir>/strongswan/<instance>/charon.vici`, and logging to the journal with a
  syslog identifier the status view can follow.
- The auto rules (`render.AutoInputRules`, the output auto rules), on the underlay
  and from/to the peer's address (any for remote access, or a server with a peer
  name, which the resolved address set then narrows, as WireGuard's endpoints do):
  UDP 500 and 4500, IP protocol 50. Their names are "ipsec <name>". Remote access
  opens 500/4500 from anywhere on the underlay, like OpenVPN's `listen`.
- No special case in the filter chains: the decrypted packets come in on
  `iifname ipsec0`. ESP that reaches the forward chain is not ours (a transit
  tunnel) and is filtered like any other protocol.

Rendering stays pure. A resolved peer address is the agent's (like
`Options.Delegated`), passed in `Options`, never written into the document.

## Agent

- **Devices.** The xfrm device is created in the instance's namespace
  (`ip link add ipsec0 type xfrm dev <underlay> if_id <n>`), addressed, MTU set,
  brought up and enslaved to its VRF. It is planned from `ip -j -d link` output
  in `netstate.go` like the others: recreated when the underlay or `if_id`
  changes. The agent owns devices of kind xfrm in its namespaces.
- **Daemon.** charon runs per instance:
  - the host: the distribution's `strongswan.service`, masked until used, then
    unmasked like `named`;
  - a virtual firewall: `portitor-strongswan@<instance>`, through
    `netns-exec` and sandboxed like the other per-instance units. charon needs
    `CAP_NET_ADMIN` (XFRM) and `CAP_NET_BIND_SERVICE` but no `CAP_SYS_ADMIN`
    (tested: also `NET_RAW`, `SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`).

  A changed `swanctl.conf` is `swanctl --load-all` over the VICI socket, a reload
  that keeps the SAs whose connections didn't change. A changed `strongswan.conf`
  restarts charon. The units come from `render.Units` and the paths from
  `render.Paths.Files(instance)`. The AppArmor profile for charon
  (`usr.lib.ipsec.charon`) gets the instance directories (`deploy/apparmor`).
- **Ownership.** The XFRM state and policies in an instance's namespace are
  charon's, which means the agent's. The agent doesn't flush them itself: charon
  removes its own when it stops.
- **Remote access: addresses and routes.** The pool is routed to the xfrm device
  (proto 99, in its VRF's table). The clients' virtual addresses are inside the
  pool and reached through the device, so no per-client route is needed: the
  `if_id` and the SA's selectors (one /32 or /128 per client) pick the SA.
- **Status:** `GET /v1/ipsec` returns, per interface, the IKE SA and child SAs
  (state, peer, established time, rekey time, bytes and packets in and out, the
  remote-access users with their virtual addresses), from VICI `list-sas` (a small
  VICI client in Go, `internal/agent/vici.go`, rather than parsing `swanctl`'s
  text). It goes into `portitor-state.yang` (state `vpn ipsec`) and so into SNMP.
  Tenant-filtered like the others.
- **Actions:** `vpn ipsec <name> reset` (VICI `terminate` then `initiate`), and
  `disconnect <user>` for remote access. YANG actions, so the API, the CLI's
  `tools` and NETCONF have them.
- **Peer names** are resolved and re-resolved as WireGuard's endpoints are
  (`wgresolve`). A change re-renders the auto rules and reloads swanctl.

## Authentication

### Site-to-site

- **PSK:** a `px:secret` leaf. The GUI can generate a strong one, as an action.
  It is in `swanctl.conf` (a `Secret` file) and redacted in the deployment
  history.
- **Certificates:** ours is an instance certificate (generated, signed by a
  firewall CA, imported, or ACME), the same leafref as OpenVPN's. We trust the
  peer through a firewall `certificate-authority` (or an imported CA certificate
  without its key), and `remote-id` pins the peer's identity (its subject or a
  SAN). A changed certificate file reloads swanctl's credentials (`swanctl
  --load-creds`), as OpenVPN's `watchCert` restarts OpenVPN.

### Remote access: who may log in

These are exactly OpenVPN's rules, from the same document fields: every
portitor-config user, with `require-role` only the role's members (a directory
user counting as a member through the role's mapped groups), an instance admin's
role always their VF's, and with `two-factor` a TOTP code too, each step good
once. Users the agent lets in that portitor-config doesn't have yet (a directory
user's first login) are reported through `GET /v1/directory/logins`, which
`runDirectorySync` already copies in. On apply, the agent terminates the SAs of
users no longer allowed (VICI `terminate` by identity), as it kills OpenVPN
sessions.

So the logic is shared. The work is to move OpenVPN's login check
(`internal/agent/openvpn.go`: the user lookup, the bcrypt or LDAP check, TOTP,
role) into a function both VPNs call, `agent.checkVPNLogin(inst, user, password,
code)`. This is a refactor of existing code with no behaviour change, done before
IPsec and tested with OpenVPN's tests.

### Remote access: how the password reaches the agent

Local users have bcrypt hashes, and directory users are checked by an LDAP bind.
Both need the **plain password** at the server. That rules out EAP-MSCHAPv2 (it
needs the NT hash; except for AD users, whose domain controller checks it, D7) and EAP-MD5. The methods that carry the password are EAP-GTC
and EAP-TTLS with PAP inside.

charon checks no password itself. Its `eap-radius` plugin forwards the client's
EAP conversation to a RADIUS server. **The agent is that RADIUS server**: a
listener on `127.0.0.1` (and `::1`) in the instance's namespace, opened by
`withNetns` as the probes' sockets are, on a port fixed per instance, with a
shared secret the agent generates per instance (in `<state_dir>`, written into
the instance's `strongswan.conf` as the `eap-radius` secret, never in the document).
The agent answers:

- **EAP-GTC** (phase 2, tested through charon to FreeRADIUS standing in for the
  agent): the password, and with two-factor the TOTP code appended (`password` +
  6 digits), since that works with every GTC client. Then `checkVPNLogin`. Access-Accept carries nothing else: the
  virtual address comes from charon's pool.
- **EAP-TTLS/PAP** (phase 3): the method Windows and Apple clients offer for a
  password that isn't MSCHAPv2. charon can't terminate it: its `eap-ttls`
  server takes only EAP inner methods (`phase2_method`), and PAP isn't EAP. With
  `eap-radius`, charon passes the whole TTLS conversation through, TLS included
  (tested), so **the agent terminates the TLS**: an EAP-TTLS server in Go
  (`crypto/tls` over the EAP-TTLS fragments, RFC 5281, inner PAP's AVPs), with the
  IPsec server's certificate. That is more code than GTC, so phase 3.

The agent parses the RADIUS packets, which come only from loopback in its own
namespace and carry the shared secret's authenticator. It is a small, strict
parser (RFC 2865/2869/3579: Access-Request, EAP-Message, Message-Authenticator),
with tests from captured packets. This keeps the agent the single place that
checks VPN logins, the same as OpenVPN's management socket, and no script or PAM
module runs.

The RADIUS code comes from factum2's `internal/radius` (same author and
licence, as `ldapauth` came), copied into `internal/radius` and cut down. It
brings `packet.go` (parsing, Message-Authenticator required and checked,
responses with their authenticators) and the replay cache. factum2's server,
policy, device index and LDAP calls stay behind: the policy here is
`checkVPNLogin`. New here: the EAP-Message (79) and State (24) attributes,
Access-Challenge (11), and the EAP-GTC exchange (identity, GTC request, check,
EAP-Success). The response code is already a parameter of `response`. Its
`mschap.go` and `adlogon.go` check MS-CHAPv2 at an AD domain controller over
NETLOGON, without any stored hash. That could give EAP-MSCHAPv2 to *directory*
users of AD (see D7).

FreeRADIUS is not used. It would be one more daemon per instance with its own
rendered configuration, and its `exec`/`rest` modules would call back into the
agent for the users, TOTP and roles. That is `checkVPNLogin` again, with a hop
in between.

Alternatives rejected:
- *FreeRADIUS* (above).
- *PAM (`eap-gtc` with a PAM backend calling the agent):* a script hop, and PAM
  configuration per instance.
- *XAuth:* IKEv1 only.
- *Storing an NT hash per user for MSCHAPv2* (see D4).

### Remote access: certificates

`auth certificate` lets a client log in with a user certificate (IKEv2 public
key, or EAP-TLS for the clients that only do EAP) signed by `client-ca`. The
certificate's identity (its SAN email or CN) names a portitor-config user. Users
get certificates from a new user action, `generate-vpn-certificate`, signed by
the firewall CA. It is global admins only and is answered as a file (a PKCS#12
with its passphrase), so it is a GUI action.

charon checks the signature, not our users. So that a removed user or a lost role
locks the client out:

- Certificate logins go through `eap-radius` too when EAP-TLS is used, so the
  agent checks the identity with `checkVPNLogin` without a password.
- For IKEv2 public-key logins, the render writes one connection per allowed
  user, each with `remote { auth = pubkey; id = <the user's certificate
  identity> }`. charon then refuses anyone else during IKE_AUTH, before a child
  SA exists (tested: an identity not listed gets `AUTH_FAILED`). The rules stay
  in the pure render, from the document's users. Debian has no `ext-auth`
  plugin, and a check after VICI's `ike-updown` would leave a moment in which the
  child SA is up. The agent still terminates on apply, as above.
- Revocation: the CA's CRL, kept by the firewall CA, loaded by swanctl
  (`--load-creds`). Deleting a user revokes their certificates.

### Which clients can do what

Not testable in containers *(verify on real clients)*; expected:

| Client | Password (local/LDAP) | Certificate |
|---|---|---|
| strongSwan app (Android), NetworkManager-strongswan (Linux) | EAP-GTC | public key, EAP-TLS |
| Windows built-in IKEv2 | EAP-MSCHAPv2, AD users only (phase 3); EAP-TTLS/PAP (phase 4) | EAP-TLS, machine certificate |
| macOS / iOS built-in IKEv2 | EAP-MSCHAPv2, AD users only (phase 3); no TTLS in Apple's IKEv2 (found in phase 4) | public key, EAP-TLS |
| Android built-in IKEv2 | EAP-MSCHAPv2, AD users only (phase 3) | public key |

Phase 2 is therefore strongSwan clients and every client with certificates.
Phase 3 (MS-CHAPv2 at AD, D7) brings passwords to the built-in clients for AD
users, and phase 4 (TTLS/PAP) to Windows and Apple for every user. A client profile
(Apple `.mobileconfig`, Windows PowerShell, strongSwan `.sswan`) per user is a GUI
action answering a file, like OpenVPN's client config.

## HA (firewall cluster)

The standby has the same configuration, its gate closed, so its charon does
nothing reachable. After a takeover the peers' DPD (30 s by default) notices and
they re-establish the IKE SA with the new active host, which has the same
addresses. That is a few seconds without the tunnel, plus the DPD time. charon's
`ha` plugin (SA sync) is left out at first: it needs a cluster IP and its own
segment (see D6). charon must initiate (`start always`) only on the active host,
so the agent tells it on takeover (VICI `initiate`) and the standby's connections
use `start_action = none` *(verify behind a closed gate)*.

## GUI

The pages follow OpenVPN's. VPN → IPsec: a `CrudPage` on `vfApi('vpn/ipsec')`,
creating the interface and its settings together, with a site-to-site / remote
access switch that shows the matching fields, proposal presets, a "generate PSK"
button, and a status tab from `GET /v1/ipsec` with `AutoRefreshButton`. A user's
form gets "VPN certificate" and the client profiles. The docs get
`docs/ipsec.md`: site-to-site with the common vendors' settings, remote access per
client, and the route-based statement (no policy mode).

## Interop notes

- Most vendors call this route-based or VTI, so peers that do route-based
  negotiate `0.0.0.0/0 ↔ 0.0.0.0/0`.
- A policy-based peer (it wants its subnets as selectors): set `local-ts` and
  `remote-ts` to those subnets. The tunnel is still our interface, with routes
  to the remote subnets through it. Several subnet pairs give several child SAs
  on the same `if_id`, which works.
- Cloud VPNs (AWS, Azure, GCP) are route-based with BGP over link addresses
  (169.254.x.x/30). That needs nothing special: interface addresses plus BGP.

## Phases

0. Refactors with no behaviour change: VPN users in the document per instance
   (`Instance.VPNUsers`), and `checkVPNLogin` shared by OpenVPN.
1. Site-to-site: the interface kind, `vpn ipsec`, fwconfig and validation, render
   (`swanctl.conf`, `strongswan.conf`, auto rules), agent (xfrm devices, units,
   reload, VICI status), state and SNMP, GUI, docs, and a `dev/lab` test between
   two containers.
2. Remote access with certificates and EAP-GTC: the agent's RADIUS, the user
   certificate action, the per-user connections, the pool, the `.sswan` profile.
3. EAP-MSCHAPv2 for AD directory users (D7): factum2's `mschap.go` and
   `adlogon.go`, the EAP-MSCHAPv2 exchange and MS-MPPE keys in the
   Access-Accept, the directory server's computer account (a `px:secret`), and
   the Windows and Android profiles.
4. EAP-TTLS/PAP (the agent's EAP-TTLS server) and the Apple profiles.
5. Maybe: IKEv1 site-to-site, charon's HA plugin.

## Costs

- Packages: `charon-systemd` (or `strongswan-charon`), `strongswan-swanctl`,
  `libcharon-extra-plugins` (eap-radius, eap-tls, eap-ttls), added to `install.py`'s
  `AGENT_PACKAGES` and `iso/packages.txt`.
- `github.com/oiweiwei/go-msrpc` (D7), as in factum2.
- The RADIUS listener and parser in the agent, and in phase 3 its EAP-TTLS server (an attack surface only on loopback
  inside the namespace, but the agent is root, so parse strictly).
- A VICI client in Go (a simple length-prefixed format; no new dependency).

## As built (phases 0 and 1)

- **Phase 0.** `fwconfig.VPNLogin` (users, required role, role groups,
  two-factor) is embedded in `fwconfig.OpenVPN`, its JSON unchanged, and will be in
  the IPsec server: not one list per instance, as `Denied` is per required role.
  The builder makes it in one place (`data.vpnLogin`), and the agent checks a login
  in one place (`vpnAuth.login`, `internal/agent/vpnlogin.go`, one for all VPN
  servers so a TOTP code is good once on all of them). OpenVPN's tests pass
  unchanged.
- **charon's unit** is Portitor's for every instance, the host's too
  (`portitor-strongswan@<instance>`), not the distribution's `strongswan.service`
  for the host as planned: that one reads `/etc/swanctl`, and a host-only special
  case is what the DHCP server avoids the same way. It runs `charon-systemd`, not
  `charon`, which writes a fixed `/run/charon.pid` that two instances would share.
  The stroke plugin is off (its socket would be in the read-only `/run`).
  The unit loads the tunnels itself when charon starts (`ExecStartPost=swanctl
  --load-all`): a charon restarted by systemd (a crash, or the agent's restart,
  `PartOf=`) came back empty in the lab, and the agent loads only on a change.
- **if_id** is the builder's: the interface's entry id, which survives a rename and
  is never another's, so adding or removing a tunnel never recreates another
  tunnel's device.
- **A peer's DNS name** is charon's to resolve (`remote_addrs`): no resolver in the
  agent. Its auto rules then accept IKE and ESP from any address on the underlay.
- **`unique = replace`** on every connection: both ends starting at once (or a
  restarted peer) left two IKE SAs in the lab; now the new one replaces the old.
- **Pre-shared keys** are found by the peer's identity (`ike-<iface> { id = <remote
  id or peer address> }`), so tunnels with different keys never mix. The
  `generate-psk` action makes one (32 random bytes, base64) and answers it once.
- **Not built yet in phase 1:** the `reset` action, reloading credentials when an
  ACME certificate is renewed (`swanctl --load-creds`; until then a commit or a
  restart picks it up), and the HA takeover's `initiate` (charon keeps trying
  instead, `keyingtries = 0`).

## As built (phase 2)

- **The RADIUS server** is `internal/radius`: factum2's packet code (parsing, the
  Message-Authenticator required, responses), with EAP-Message, State and
  Access-Challenge, and EAP-GTC; a Nak or any other method is refused. A
  retransmit is answered from a cache of answers by request id and authenticator,
  never checked again (a refused login waits 2 s, charon retransmits after 2 s; a
  TOTP code would otherwise count twice). The agent listens on
  `127.0.0.1:18129` in each instance's namespace with password logins
  (`ipsecradius.go`), from loopback alone. The secret is the agent's
  (`<state_dir>/ipsec-radius.secret`), passed to the renderer in `Options`, as
  rendering stays pure; `strongswan.conf` is then a `Secret` file.
- **Two-factor**: the code is the last six digits of what the client sends, for a
  user with a TOTP secret (or everyone, when required). No second GTC round.
- **Certificate logins** are an allow-list in the rendered config: one connection
  per allowed user, `remote { id = "CN=<user>" }`, as tested before (now the user's name, see "As built (after phase 4)"). The users are
  those not denied (a certificate carries no groups, so a directory user outside
  the role's members is not one). Certificates are made by the tunnel's GUI action
  `user-certificate`, a view: PKCS#12 (go-pkcs12's Modern2023, already a
  dependency through lego) with a random passphrase, answered once as JSON; it is
  kept nowhere, and needs no revocation: the allow-list ends a user's logins.
- **The server's identity** defaults to its certificate's first DNS name (of the
  chain, for a generated or imported one), which the OS clients check.
- **Keys**: swanctl's `secrets { private-x { file } }` gives only a passphrase for
  a key in its `private/` directory and loads nothing. The agent links the
  tunnels' certificates' keys into `private/` beside `swanctl.conf` before each
  load (this also fixes site-to-site with certificates, which phase 1 had wrong),
  and each commit reloads the credentials (`--load-creds`), for a certificate
  issued since.
- **The status** maps `<iface>-cert<n>` to its interface and gives each client's
  user (its EAP identity, which charon leaves out when it is the IKE identity, or
  its certificate's CN) and addresses.
- **Ending sessions**: every commit lists the SAs over VICI and ends those of
  connections taken out and of users no longer allowed (listed and denied, or a
  certificate user not in the list); directory users not yet copied in are left.
- **Lab** (2026-12-02): a strongSwan client logged in with EAP-GTC as a local user
  (`checked_by=local`), got `10.20.0.2`; a wrong password got EAP-Failure after
  2 s, checked once; a certificate made by the action (imported from its PKCS#12
  with OpenSSL) logged in as `CN=admin`; requiring a role nobody had ended that
  session on the next commit and refused the password login.
- **Not built**: the `.sswan`, `.mobileconfig` and Windows profiles; IPv6 for the
  RADIUS socket (charon reaches it on 127.0.0.1).

## As built (phase 3)

- **EAP-MSCHAPv2** in `internal/radius` (`mschapv2.go`): the challenge, the
  response, the success request with the authenticator response, and the
  client's acknowledgment, answered with the Access-Accept carrying
  MS-MPPE-Recv-Key and -Send-Key (RFC 3079 keys, RFC 2548 encryption). Tested with
  RFC 2759's and RFC 3079's vectors, and in the lab: the strongSwan client's MSK
  matched (IKE AUTH verified both ways), so the key order is right.
- **Which method**: after the identity, a local user is offered GTC (no NT hash
  here), anyone else MS-CHAPv2 when the tunnel offers it; a Nak picks the other.
- **The check**: at each AD server of the directory with a computer account
  (`LDAPServer.MachineAccount`, `MachinePassword` a secret, `MachineDomain`), over
  NETLOGON (factum2's `adlogon.go` in `ldapauth/netlogon.go`), then the user's
  groups by `ldapauth.Lookup` (search identity, no password) for the required
  role. Two-factor can't be given, so a user it applies to is refused, as is a
  local user.
- **go-msrpc**, found in the lab, with fixes factum2's copy likely needs too:
  - the secure channel's credential is taken from go-msrpc's process-wide store
    alone (a context's own is refused at the Netlogon step as "defective
    credential"), and that store only grows. So each check runs in a process of
    its own, `portitor-agent netlogon-verify` (JSON on stdin; the computer
    password on no command line), which also keeps the RPC library's state out of
    the agent.
  - SPNEGO, NTLM and Netlogon must all be mechanisms (the first bind is NTLM);
    with Netlogon alone the bind fails ("client challenge is missing").
  - `ParameterControl` needs `MSV1_0_ALLOW_MSVCHAPV2` (go-msrpc's
    `IdentityAllowNTLMv1`, 0x00010000): a domain controller that refuses NTLMv1
    accepts MS-CHAPv2's NTLMv1-style response with it, as from NPS.
  - Samba's endpoint mapper names a port for Netlogon that refuses it; when the
    mapped port says "abstract syntax not supported", the mapper's other TCP
    ports are tried (Samba's is the first).
- **Lab**: Samba 4.22 AD DC in a container on the lab's WAN (provisioning needs
  ID mapping and xattr workarounds rootless podman forces, test-only), with
  `ntlm auth = mschapv2-and-ntlmv2-only`: alice (in the role's group) logged in
  with EAP-MSCHAPv2, `checked_by=dc1`; bob (not in it) refused as not a member; a
  wrong password refused by the domain controller. Not tested against a Windows
  domain controller.

## Lab results (2026-12-02)

Debian trixie, strongSwan from Debian, FreeRADIUS standing in for the agent's
RADIUS server, in rootless podman containers (a user namespace each, so
`CAP_SYS_ADMIN` truly absent). Scripts were throwaway, in the session's scratchpad.

- **Route-based site-to-site** (PSK, IKEv2, `if_id` 42, `0.0.0.0/0` both ways):
  established, traffic over the xfrm device. Traffic not routed to it (the peer's
  own address on the underlay) went in clear, so nothing outside the tunnel's
  routes is captured. A prefix routed to the device went through it. nftables
  on the receiving side matched `iifname "ipsec0"`.
- **charon without `CAP_SYS_ADMIN`:** works with `NET_ADMIN`, `NET_BIND_SERVICE`,
  `NET_RAW`, `SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`.
- **IKE moves to UDP 4500** after IKE_SA_INIT even without NAT (MOBIKE), so the
  auto rules need 500 and 4500 always.
- **MTU 1400:** a 1400-byte packet with DF set passes, 1401 is refused locally.
- **Proposal strings:** `prfsha384`, not `prf-sha384`.
- **Remote access, EAP-GTC through `eap-radius`:** a strongSwan client logged in,
  got a pool address on the server's xfrm device (`if_id` 43) and passed traffic;
  a wrong password got `AUTH_FAILED`. The RADIUS server saw an ordinary EAP-GTC
  exchange from `127.0.0.1`.
- **Remote access, EAP-TTLS through `eap-radius`:** the RADIUS server ran the
  TLS handshake itself: charon terminates nothing. Hence the agent's EAP-TTLS
  server for phase 3.
- **Certificate logins limited by identity:** with `remote id = alice@test`,
  bob's valid certificate got `AUTH_FAILED`; with `bob@test` it got in.
- Not tested: the operating systems' own clients (Windows, macOS, iOS, Android),
  and `start_action` behind a closed HA gate (needs the lab cluster).

## As built (phase 4)

- **EAP-TTLS/PAP in the agent's RADIUS server** (`internal/radius/ttls.go`):
  `crypto/tls` as a server on a `net.Conn` made of the EAP messages. Each client
  has a goroutine running the TLS server; a response's TLS records (its
  fragments joined, L/M flags) go in, and what the server writes until its next
  `Read` comes out, in fragments of 1000 bytes (an IKE message must not need IP
  fragments), each acknowledged by an empty response. The session carries the
  goroutine between the Access-Challenges (by State); an expired, refused or
  Nak'd session cancels it.
- **TLS 1.2 only:** the keys are RFC 5281's, `ExportKeyingMaterial("ttls keying
  material")`, the MSK's first half as MS-MPPE-Recv-Key, the second as Send-Key;
  TLS 1.3 for TTLS (RFC 9427) derives them otherwise. For a client without the
  extended master secret, the agent is built with `//go:debug tlsunsafeekm=1`.
- **Inner PAP alone** (User-Name and User-Password AVPs, the password with the
  TOTP code after it as for GTC, checked by the same `Check`). A mandatory AVP of
  another inner method is refused. strongSwan's own client does only EAP inside
  TTLS, so it can't use this; Windows does PAP. Apple's IKEv2 client turned out
  to take only EAP-MSCHAPv2 for a password (and EAP-TLS), not TTLS: macOS and
  iOS users log in by MS-CHAPv2 (AD) or a certificate.
- **The inner user must be the outer EAP identity**, otherwise refused (logged):
  charon's session is the outer identity's, which a commit's check of who may log
  in (`endStaleIPsec`) reads. A profile with an anonymous outer identity is refused.
- **The certificate** is the tunnel's (the same as IKE's), read at each login from
  the certificate directory, so a renewed one is taken without a restart.
- **Offered:** GTC first (MS-CHAPv2 to directory users when on); a client that
  wants TTLS answers with a Nak, which picks it. No setting: TTLS is on with
  password logins.
- **Tested** in the lab with wpa_supplicant's `eapol_test` against the agent's
  RADIUS server: alice (AD, via LDAP bind) accepted, the MPPE keys equal to the
  client's MSK, a wrong password and a user outside the required role refused.
  Not tested: through charon with a real Windows or Apple client (charon passes
  EAP through unchanged, as the GTC and MS-CHAPv2 tests showed).

## As built (after phase 4)

- **Certificates renewed outside a commit** (ACME, or copied from the HA peer):
  `ipsecCertLoop` hashes each instance's IPsec certificates every minute against
  what was last loaded (`Agent.ipsecCerts`, set by `applyIPsec`) and runs
  `swanctl --load-all --clear` on a change. `--clear` matters: without it charon
  keeps the old certificate beside the new one for the same identity (seen in the
  lab), and the connections hold their `certs` files, so `--load-creds` alone
  wouldn't take a renewal. Every commit loads with `--load-all --clear` too; the
  SAs stay (tested: the site-to-site SA stayed up, only the new serial listed).
- **HA takeover** (`ipsecTakeover`, from `onTakeover`): for each site-to-site
  tunnel that starts always, `swanctl --terminate --ike <name> --force` (the
  half-open try behind the closed gate; no SA is no error) and `--initiate
  --child <name> --timeout -1`. The peer replaces its SA with the old active host
  (`unique = replace` on a Portitor peer). Checked on one host: up again in 2 s;
  not yet run in a cluster. Refines D6: DPD is still the recovery for passive
  tunnels and remote-access clients.

- **Client profiles** (`web/ipsecprofile.go`, GUI action `client-profile`;
  `user-certificate` with `format=sswan`): Windows a PowerShell script
  (`New-EapConfiguration -Ttls -TunneledNonEapAuthMethod Pap`, `Add-VpnConnection
  -TunnelType Ikev2`, `Set-VpnConnectionIPsecConfiguration` to AES-256/SHA-256/
  group 14 and GCM ESP, which the server's defaults take; Windows' own defaults
  include MODP-1024), the strongSwan app's `.sswan` (`ikev2-eap`, or `ikev2-cert`
  with the PKCS#12), Apple's `.mobileconfig` (IKEv2, `AuthenticationMethod None`,
  `ExtendedAuthEnabled`, so EAP-MSCHAPv2; offered only with MS-CHAPv2 on). The
  server's identity and private CA come from the agent (`GET
  /v1/ipsec/<instance>/<interface>/ca`), as ACME chains are only there. UUIDs are
  derived from the server and tunnel, so a new profile replaces the old one.
  Generated and checked for content; not yet imported on a real device.
- **Certificate users' identity is their name** (decided 2026-12-02), not the
  DN `CN=<user>`: Apple's `LocalIdentifier` is a string whose type Apple infers
  (FQDN, e-mail, address), so it can't send a DN. A user's certificate carries the
  name as a subjectAltName (an e-mail address with @, else a DNS name; charon
  types the `id` the same way) and each per-user connection's `id` is the name.
  The `.sswan` profile sets `local.id`; Apple's profile (`user-certificate`
  `format=apple`: the PKCS#12 payload, `AuthenticationMethod Certificate`)
  `LocalIdentifier`. Certificates made before (DN only) no longer log in. Tested
  in the lab with the strongSwan client sending `alice` as its identity; not on
  an Apple device.

## Decisions

- **D1 Route-based only.** Decided 2026-12-02: yes, no policy mode.
- **D2 IKEv1.** Decided 2026-12-02: site-to-site only, phase 4, if asked for.
- **D3 Password transport.** Decided 2026-12-02: the agent as a loopback RADIUS server for
  charon's eap-radius (EAP-GTC first, TTLS/PAP later). Alternative: an external
  RADIUS server option for people who have NPS/FreeRADIUS. That could come as
  well, as a `radius-server` leaf that replaces the agent's.
- **D4 MSCHAPv2 from stored hashes** (Android built-in, simplest Windows setup). Decided 2026-12-02: no
  (D7 gives it to AD users without a stored hash). It
  would need an NT hash (MD4) of each user's password stored beside the bcrypt
  hash, a weaker secret kept for every user. Directory users could only get it
  through an external NPS (D3's alternative).
- **D5 Users in the document per instance**, shared by OpenVPN and IPsec.
  Decided 2026-12-02: yes (phase 0). Changed when built (see "As built"): the
  users' `Denied` follows one server's required role, so each server keeps its own
  list (`fwconfig.VPNLogin`, embedded); the code that builds and checks it is
  shared.
- **D7 EAP-MSCHAPv2 for AD directory users** (decided 2026-12-02: yes, phase 3) through NETLOGON (factum2's
  `adlogon.go`): the built-in clients of Windows and Android with a password,
  without TTLS, for AD users only (local and OpenLDAP users still need GTC or
  TTLS). It costs a computer account in AD and the `go-msrpc` dependency, and
  IKEv2 needs the MSK from the session key NETLOGON returns (verified against
  Samba, see "As built (phase 3)").
- **D6 HA.** Decided 2026-12-02: re-establish by DPD after a takeover. No SA sync for now.
