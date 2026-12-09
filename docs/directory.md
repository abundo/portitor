<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Directory

**Admin → Directory** holds who may log in, as one tree:

- **Local**: the firewall's own **users** and **roles**
- **OpenLDAP** and **Active Directory** servers, in the order logins try them

Select a node to edit it on the right.

Every login takes the same path, to the GUI and to [OpenVPN](openvpn.md):

1. A **local user** (added here, with a password) is checked against their
   password.
2. A **directory user** (copied from a server, below) is checked at the
   servers again, so a disabled or changed directory account takes effect at
   once.
3. An **unknown** user is checked at each enabled server in turn. Servers that are
   down or refuse are skipped. If none accepts, the login is refused. The first
   that accepts lets the user in, and **adds** them to Users:
   - name, email, server
   - global role **none** (only what their roles grant)
   - the roles their groups map to

A copied user shows their server under Users (**From**). Their password is the
directory's: they change it there, not here. Two-factor login works for them as
for any user. **Set a local password** makes one a local user.

## Servers

**OpenLDAP** and **Active Directory** add a server. Drag a server above or
below another to change the order logins try them.

- **Host** and **Port**: the server as the firewall host resolves and reaches it
  (636 for LDAPS, 389 otherwise).
- **TLS**: **LDAPS**, **StartTLS** (TLS before anything is sent) or **None**
  (passwords in clear text: only on a trusted network). **CA certificate**: the CA
  of the server's certificate (an Active Directory's own enterprise CA), PEM;
  empty: the system's CAs. **Skip certificate check** is only for testing.
- **Bind DN** and **password**: the account that looks users up, e.g.
  `CN=svc-portitor,CN=Users,DC=example,DC=com`; empty: anonymously. The password
  is never shown again once saved.
- **Base DN**: where users are looked for, and below.
- **User filter**: finds the user, `%s` the name logged in with. Empty:
  `(sAMAccountName=%s)` for Active Directory, `(uid=%s)` for OpenLDAP.
  `(userPrincipalName=%s)` logs in with `user@domain`.
- **Attributes**: read for the copy of a user: email (`mail`), name
  (`displayName`) and groups (`memberOf`; OpenLDAP needs its memberof overlay).

**Test** connects, binds with the account and searches the base DN, with the
form as it is (the stored password when the field is empty).

Expand a server to browse its tree (read-only), as the bind account sees it.
Selecting a group shows the roles it maps to; pick a role and a level and
**Map** to add one.

## Authorization

**Groups to roles** makes a group's members members of a role (admin or viewer, or
for an OpenVPN required role).

- The group is its DN, as in the users' `memberOf` (case-insensitive).
- Roles follow groups at each login: leaving the group removes the role.
- Roles no group maps to are not changed.

## Computer account (Active Directory)

An Active Directory server may have a **computer account** of the domain
(`FW1$`), its password and the domain's NetBIOS name. With it the firewall checks
IPsec MS-CHAPv2 logins (the clients built into Windows and Android) at the
domain controller, which never tells the firewall the password. See
[IPsec](ipsec.md#logins).
