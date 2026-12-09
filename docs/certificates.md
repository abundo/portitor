<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Certificates

*Services → Certificates* gets TLS certificates from Let's Encrypt (ACME). The CA
checks each domain of the certificate with one of two challenges:

- **HTTP-01**: the CA fetches a token from
  `http://<domain>/.well-known/acme-challenge/`, so every domain must reach the
  firewall from the Internet. See below.
- **DNS-01**: the firewall puts a TXT record at `_acme-challenge.<domain>`, so the
  domains need not be reachable at all: internal names, and wildcards
  (`*.example.com`), work. See [DNS-01](#dns-01).

With HTTP-01:

- Every domain must resolve (A, and AAAA if it has one) to an address of the
  certificate's *Interface*, the WAN say. A DNS update (DNS, *New DNS update*)
  can keep those records.
- Port 80 is opened on the certificate's interface only while a challenge is answered.
- A port forward of port 80 on that interface breaks this: remove it, or get the
  certificate on the server behind it.
- Ordered at deploy, and again when SANs, common name, CA or key type change.
- Renewed when two thirds of the lifetime have passed (30 days before the end of a
  90-day certificate).
- A failed order is retried after 10 minutes, doubling up to 12 hours.
- The *State* column shows until when the certificate is valid, and the last
  error.
- Try *Let's Encrypt staging* first: its certificates are not trusted, but its rate
  limits are far higher than production's (5 failed validations per hour per domain).

### DNS-01

A DNS-01 certificate uses a *DNS update client* (*Services → DNS update*) of the
same virtual firewall. Its provider and credentials write the TXT records in the
client's zone.

- The client's records, interface and switch don't matter. A client used only for
  certificates can be disabled and have no records.
- A client used by a certificate can't be deleted.
- **Names in another zone (CNAME):** a CNAME at `_acme-challenge.<domain>` is
  followed. Your internal zones then need no API credentials; one CNAME per name
  points into a zone the client can write:

  ```
  _acme-challenge.nas.corp.example.com.  CNAME  nas.acme.example.net.
  _acme-challenge.corp.example.com.      CNAME  corp.acme.example.net.   ; also *.corp.example.com
  ```

  Here the client's zone is `acme.example.net`. Without a CNAME,
  `_acme-challenge.<domain>` must be in the client's zone.
- Both the firewall host's resolvers and public DNS must see the CNAMEs. The
  client's zone must be public.
- `example.com` and `*.example.com` can share one certificate.
- The firewall waits up to 5 minutes for the record to reach the zone's nameservers.
- RFC 2136 updates are sent from the virtual firewall; provider APIs are called from
  the firewall host.

### The certificate store

The *Certificate store* tab shows the certificates as a tree by certification path:
each certificate under the CA that signed it (*ISRG Root X1* → *R11* → your
certificate).

- An issuer that is not a certificate of this virtual firewall is shown by name.
- A certificate not yet obtained is at the top.
- The arrow before an issuer folds it.

### Imported certificates

To use a certificate from another CA:

1. On the *Certificate store* tab, click *Import certificate*.
2. Give the PEM files (certificate, intermediates and private key; one file may hold
   all), or paste the PEM. The key must match the certificate.
3. Commit.

- It is never renewed. Its state turns *expired* after its end date.
- To replace it, edit it on the *ACME certificates* tab and paste the new certificate
  (and key, unless reused).
- The key is never shown again, and is redacted in the deployment history.

### Certificate authorities

Certificate authorities (CAs) belong to the **firewall**, not a virtual firewall
(*Certificate authorities* tab; `certificate-authority` in the CLI). Only global
admins manage them.

- A CA is kept in the configuration, key included, and is not deployed. Signed
  certificates carry it in their chain.
- **New CA** makes one (ten years by default), or imports one with its key.
- A CA can't be added as an ordinary certificate.
- **Export** downloads its certificate (PEM or DER, no key). Add it to clients' trust
  stores: on Debian, `/usr/local/share/ca-certificates/<name>.crt` and
  `update-ca-certificates`; on Windows, *Trusted Root Certification Authorities*.
- **Sign for &lt;VF&gt;** on its row opens *Create certificate* (below) for the
  virtual firewall selected in the top bar, signed by that CA.

Deleting a CA leaves the certificates it signed as they are.

### Created certificates

*Create certificate* (*Certificate store* tab) makes a key and server certificate in
the selected virtual firewall.

- *Signed by* a firewall CA (global admins only), or self-signed.
- SANs: DNS names, wildcards, IP addresses.
- Valid 825 days by default (Apple's maximum), never past the CA's end.
- Deployed at the next commit. Never renewed: make a new one before it ends.

### The GUI's own certificate

To serve the GUI with one of these, select it under *Settings → Portitor web*.

- It takes effect at once. Renewals need no restart.
- Its name must match the address you browse to.

Behind portitor-manager, the browser sees portitor-manager's certificate instead.

## ACME proxy

The *ACME proxy* tab of *Services → Certificates* is an ACME server for hosts behind
the firewall.

1. The host runs its usual ACME client (certbot, Caddy, Traefik, lego, acme.sh) with
   the proxy's directory URL instead of Let's Encrypt's.
2. The client proves control of a name over the internal network (HTTP-01).
3. The firewall gets the certificate from Let's Encrypt.

Each policy says how Let's Encrypt checks its names:

- **DNS-01**, through a DNS update client. Only the firewall holds the DNS
  credentials, and the hosts need not be reachable from the Internet.
- **HTTP-01**, answered by the firewall on port 80 of an interface (the WAN). The
  names must resolve to that interface from the Internet, and port 80 must not be
  forwarded. Inside, they may resolve to the hosts (split DNS). No DNS credentials
  needed.

1. For DNS-01, make a DNS update client (*Services → DNS update*) whose zone holds
   the names' `_acme-challenge` records, or their CNAME targets, as for a
   [DNS-01 certificate](#dns-01).
2. Add a policy:
   - names: `nas.lan.example.com`, or `*.lan.example.com` for any name below
   - clients: prefixes or hosts (empty: any)
   - upstream challenge, with its DNS update client or interface
3. Turn the proxy on, pick the interfaces it answers on, and commit. Its status
   shows the directory URLs, such as `https://192.168.1.1:8555/directory`.

When a client orders a name:

1. A policy must allow the name from the client's address (first match in name
   order). Otherwise the order is refused.
2. Every address the name resolves to (in the virtual firewall) must be in the
   policy's clients.
3. The firewall fetches `http://<name>/.well-known/acme-challenge/<token>`. No
   redirects: the client must answer on port 80 itself (certbot standalone or
   webroot, Caddy, Traefik).
4. Meanwhile the firewall has Let's Encrypt check the names upstream, so the
   certificate arrives within seconds of the CSR (Traefik and lego wait only 30 s).

- All names in one order must use the same upstream challenge.
- The firewall never sees the client's key. The client renews as usual.
- Let's Encrypt's rate limits apply.

Wildcard certificates can't be ordered through the proxy, since HTTP-01 can't check
them; get those as a [DNS-01 certificate](#dns-01) on the firewall.

The proxy uses HTTPS, with either a virtual firewall certificate or a self-signed one.
Clients must be given a self-signed one (download it from the status):

```sh
REQUESTS_CA_BUNDLE=/etc/ssl/acme-proxy.pem certbot certonly --standalone \
  --server https://192.168.1.1:8555/directory -d nas.lan.example.com
LEGO_CA_CERTIFICATES=/etc/ssl/acme-proxy.pem lego --server https://192.168.1.1:8555/directory ...
```

- Traefik takes `LEGO_CA_CERTIFICATES` too; Caddy takes `acme_ca_root`.
- *Issued* lists recent certificates: client, names, and errors.
- Orders in progress are lost on restart; the client orders again.

