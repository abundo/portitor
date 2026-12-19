#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Setup of a firewall installed from the Portitor ISO (portitor-setup).

Runs on tty1 at boot (portitor-firstboot.service) until it has finished
once. A text UI (Textual, python3-textual) asks for the keyboard layout
(applied at once, so the password is typed with it), the LAN and WAN
interfaces, the LAN address (static or DHCP), a DHCP server on a static
LAN (its range), the WAN address (DHCP, or static with the default
gateway), the DNS servers (empty: those the DHCP server on the DHCP WAN,
or LAN, offers, which the firewall then follows as its lease changes), a password and the time zone; before applying, LAN and WAN can be swapped. Then it:

  - writes /etc/resolv.conf (the one from the installation may be unreachable
    now; once the configuration is deployed the agent keeps it, from these
    servers or the DHCP lease's, see `portitor-config bootstrap --dns`),
  - creates the data directory and writes /etc/portitor/config.yaml, with a
    self-signed certificate for the GUI on port 443 (portitor-config),
  - creates the GUI user portitor, and sets the console user's password,
  - sets the agent up on 127.0.0.1 (portitor-config runs on the firewall),
  - runs `portitor-config bootstrap`: LAN (static or DHCP, which then takes no
    default route; the default route belongs to the WAN, unless both use
    DHCP and the LAN is chosen to take it) and WAN (DHCP or static), described as LAN and WAN, default route, input rules for
    management (the portitor-mgmt service: SSH and the GUI) and ping from the LAN, a forward rule from the LAN to the WAN,
    masquerade on the WAN, the DNS zone home.arpa with fw.home.arpa at the
    static LAN address, DNS answering on the static LAN, a DHCP server on
    the LAN if chosen (handing out the firewall as DNS server and the
    domain home.arpa, so https://fw reaches the GUI), and deploys (output has the instance's allow all
    output rule),
  - starts portitor-config and writes the GUI's address to /etc/issue.d (with
    a DHCP LAN, agetty shows its current address).

Every step can be repeated; a failed one is retried with the same answers.

The text UI has the steps in a list on the left and the form of the selected
one on the right: keyboard layout, machine type, interfaces (the NICs in one
column, the roles WAN, LAN, management, HA link in another, numbered:
arrows pick a NIC, a digit gives it that role), the interfaces' names (wan,
lan, mgmt, cluster proposed; a .link file each, written by `portitor-agent
nic-name`, and the NIC renamed before the bootstrap; dev/design-nic-names.md),
addresses (or
DHCP) of those interfaces, account, apply. Up and Down in the list switch step,
Enter or Tab move into the form, Escape back to the list; F8 and F7 go
to the next and previous step, F10 to the last step, where it applies. A step
shows done (a check) once its answers are taken, locked until it is reached.
Run again, every step is open at once.

At first boot tty1 runs it in a graphical kiosk where the machine has a
graphics device (portitor-setup-kiosk.sh: foot under cage): true colour, a
real font, and the mouse (a click picks a step, a list entry or a button).
Without one, unattended, or over a serial console, it is the text console.

Split setups: the setup first asks what the machine runs. A firewall always
keeps its configuration itself (portitor-config); portitor-manager on another
host is a portal to the GUIs of its firewalls, with users and a configuration
of its own (no database).

  both   the above: the firewall with its GUI.
  agent  the same firewall, its GUI served by portitor-manager on another host
         too. The LAN address is static, and portitor-config believes the
         browser's address that portitor-manager there passes on (trusted_proxies:
         its address or network). It ends by showing a portal string: the
         firewall's name, GUI URL and certificate fingerprint. `sudo
         portitor setup --show-join` prints it again (plain text, to copy
         over SSH).
  web    portitor-manager, the portal, on a host that is a firewall too
         (dev/design-manager-host.md): the agent and portitor-config (its GUI
         on MANAGER_CONFIG_PORT, 8444) with bootstrap's manager profile: SSH,
         both GUIs and ping from the LAN (with a portal LAN, the management
         network; the portal LAN reaches portitor-manager alone), nothing
         forwarded, no DNS or DHCP server. A portal-only host installed before
         keeps its ifupdown network when run again. The portal string of a firewall is pasted (now, or later over SSH
         with `portitor setup --join`): that adds the firewall to
         the portal's configuration. Log in to the portal as the GUI user, and
         then to each firewall there with its own users.

Firewall clusters (docs/cluster.md):

  primary    the firewall, as both, with its HA link and management
             interfaces: after the bootstrap it gives them their roles and
             addresses, lets the management network reach the GUI and SSH,
             points its own firewall at its management address, and commits.
             It ends by asking for the secondary string (later: `sudo
             portitor setup --join`), which adds the secondary and commits
             the pair.
  secondary  only its HA link and management: a unit gives them their
             addresses until the pair's first commit, the agent listens on
             every address, and portitor-config gets its own agent (set-agent)
             with no bootstrap: the primary's configuration replaces its
             own. It ends by showing the secondary string (again: `sudo
             portitor setup --show-join`), which holds the agent's token.

Run again (`portitor setup`) after it has finished, it changes the
network: the LAN and WAN interfaces (swapped, too) and addresses, the
LAN's DHCP server (turned on or its range changed; off leaves it as it is),
the default gateway, the DNS servers, the time zone and the keyboard layout, with the last answers
(SETUP_STATE) as defaults; a password is optional there. It leaves the
configuration's files, the agent and every other interface alone, runs `portitor-config
bootstrap --reconfigure`, and makes a new GUI certificate when the LAN
address changes (a portitor-manager that serves the firewall then needs its new
fingerprint).

With /etc/portitor/firstboot.answers (an ISO built with `iso/build.sh
--test`), nothing is asked and no text UI runs: it holds "key: value" lines
for lan (a name or MAC address), address (dhcp for DHCP), wan (a name or MAC
address, optional), wan_address
(empty: DHCP), default_route (lan or wan, default wan: the DHCP
interface that takes the default route when both use DHCP), gateway (on the static WAN, else on the LAN), dhcp_range
(a DHCP server on the static LAN, e.g. 192.168.1.100-192.168.1.199,
optional), dns (space separated; empty: the DHCP server's, when the LAN or WAN uses DHCP), password, hostname (default portitor, may include the domain), timezone and keyboard (an XKB layout, e.g. se). The file is removed when the setup has
finished. role (both, agent or web) picks the split setups; agent reads
web_from (portitor-manager's address or network, default the LAN network), web
reads lan and address (its own interface: the LAN, or with cluster yes the
Management interface), gateway and, with cluster yes (the manager of a firewall
cluster), portal (its optional LAN), portal_address, portal_gateway,
gateway_on (lan or portal: the one interface with the default gateway, static or from DHCP) and join (a portal
string, optional). names (not web): yes for the roles' proposed names (wan,
lan, mgmt, cluster) and/or KEY=NAME pairs, KEY a role or a NIC's MAC address
(a cluster secondary's WAN and LAN: 52:54:00:00:04:01=wan); absent, the NICs
keep their kernel names.
primary and secondary read mgmt (a name or MAC address),
mgmt_address, mgmt_gateway (optional: empty, the other host of the pair is the
gateway) and ha_link (no address: the hosts use IPv6
link-local addresses on it); primary may read join (a
secondary string), and secondary needs no lan or address.
"""

from __future__ import annotations

import argparse
import base64
import functools
import getpass
import ipaddress
import json
import os
import re
import secrets
import shutil
import urllib.parse
import socket
import ssl
import subprocess
import sys
import time
import traceback
import urllib.request
from pathlib import Path
from typing import Callable

from rich.cells import cell_len
from textual import events, on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widget import Widget
from textual.widgets import Button, Footer, Header, Input, Label, OptionList, RichLog, Select, Static
from textual.widgets.option_list import Option

DONE = Path("/var/lib/portitor/firstboot.done")
# The last answers (no password): the defaults when the setup runs again.
SETUP_STATE = Path("/var/lib/portitor/setup.json")
# The agent's names of the NICs by MAC address (internal/agent/nicnames.go):
# each one's name and the names it may have (the new one and the one before).
NIC_NAMES_FILE = Path("/var/lib/portitor/nic-names.json")
ANSWERS = Path("/etc/portitor/firstboot.answers")
LOG = Path("/var/log/portitor-setup.log")
ETC = Path("/etc/portitor")
# portitor-manager, the portal (web), and portitor-config, the firewall's
# configuration and GUI (both, agent).
WEB_YAML = ETC / "manager.yaml"
WEB_DATA = Path("/var/lib/portitor-manager")
CONFIG_YAML = ETC / "config.yaml"
AGENT_YAML = ETC / "agent.yaml"
# The GUI's certificate, which portitor-manager pins (agent).
WEB_CERT = ETC / "web.crt"
WEB_KEY = ETC / "web.key"
# Before portitor-config: portitor-web on the firewall bound port 443 with it.
OLD_WEB_DROPIN = Path("/etc/systemd/system/portitor-web.service.d/firstboot.conf")
ISSUE = Path("/etc/issue.d/portitor.issue")
RESOLV_CONF = Path("/etc/resolv.conf")
HOSTS = Path("/etc/hosts")
KEYBOARD = Path("/etc/default/keyboard")
XKB_RULES = Path("/usr/share/X11/xkb/rules/base.lst")
# The layouts when base.lst is missing.
LAYOUTS = [
    ("us", "English (US)"), ("gb", "English (UK)"), ("de", "German"), ("fr", "French"),
    ("es", "Spanish"), ("it", "Italian"), ("pt", "Portuguese"), ("nl", "Dutch"),
    ("be", "Belgian"), ("ch", "Swiss"), ("se", "Swedish"), ("no", "Norwegian"),
    ("dk", "Danish"), ("fi", "Finnish"), ("pl", "Polish"), ("cz", "Czech"),
]
PUBLIC_DNS = "1.1.1.1 8.8.8.8"
# The login user the installer created; also the agent's console user.
CONSOLE_USER = "portitor"
WEB_GROUP = "portitor"
# The service user of portitor-config and portitor-manager; it runs every
# portitor-config command, so the data directory's files stay writable for
# the service.
WEB_USER = "portitor"
CONFIG_DB_DIR = Path("/var/lib/portitor-config")
AGENT_TOKEN = ETC / "agent.token"
GUI_USER = "portitor"
GUI_PORT = 443
# The manager's host (role web): portitor-manager has 443, the host's own
# GUI (portitor-config) this port (dev/design-manager-host.md).
MANAGER_CONFIG_PORT = 8444
AGENT_LISTEN = "127.0.0.1:8443"
# From before portitor-config: the agent-only firewall's LAN address until
# its first deploy, removed now.
LAN_UNIT = Path("/etc/systemd/system/portitor-setup-lan.service")
# portitor-manager only: the host's own interface.
NET_INTERFACES = Path("/etc/network/interfaces")
# A portal string: what portitor-manager needs to serve a firewall's GUI.
PORTAL_PREFIX = "portitor-portal:"
ROLES = [
    ("both", "a standalone firewall, with its GUI"),
    ("agent", "a firewall managed by portitor-manager on another host (its own GUI too)"),
    ("web", "portitor-manager only: manages firewalls on other hosts"),
    ("primary", "the primary of a firewall cluster: the firewall, with its cluster link and management"),
    ("secondary", "the secondary of a firewall cluster: its cluster link and management; the primary configures the rest"),
]
# The roles as the setup shows them ("web" is the manager's in the answers).
ROLE_NAMES = {"both": "firewall", "agent": "managed", "web": "manager", "primary": "primary", "secondary": "secondary"}
# The machine types as the setup offers them, in two groups. The manager is
# in both: "web" with cluster false or true (a["cluster"], kept in setup.json).
# (choice id, role, cluster, label, text)
ROLE_GROUPS = [
    ("Standalone", [
        ("both", "both", False, "Firewall and manager", "a firewall with its own GUI"),
        ("agent", "agent", False, "Firewall", "a firewall managed by a manager on another host (its own GUI too)"),
        ("web", "web", False, "Manager", "manages firewalls on other hosts; one interface, the LAN"),
    ]),
    ("Firewall cluster", [
        ("primary", "primary", False, "Primary", "the firewall, with its cluster link and management"),
        ("secondary", "secondary", False, "Secondary", "its cluster link and management; the primary configures the rest"),
        ("web_cluster", "web", True, "Manager", "manages the cluster and is its witness; Management, and a LAN (optional)"),
    ]),
]
CHOICES = {cid: (role, cluster, f"{group}: {label}", text)
           for group, items in ROLE_GROUPS for cid, role, cluster, label, text in items}


def choice_of(role: str, cluster: bool) -> str:
    """The machine type's choice id of a role."""
    return "web_cluster" if role == "web" and cluster else role


def config_port(a: dict) -> int:
    """portitor-config's port: 443, but on the manager's host, where
    portitor-manager has it."""
    return MANAGER_CONFIG_PORT if a.get("role") == "web" else GUI_PORT


def manager_cluster(a: dict) -> bool:
    """portitor-manager for a firewall cluster: Management and an optional LAN."""
    return a.get("role") == "web" and bool(a.get("cluster"))
HA_ROLES = ("primary", "secondary")
# The role shown in the shell prompt (step_hostname); none on a lone firewall.
PROMPT_LABELS = {"primary": "primary", "secondary": "secondary", "web": "manager", "agent": "firewall"}
PROMPT_FILE = Path("/etc/debian_chroot")
# The agent's port, on every address in an HA pair: the peer and the
# witness reach it over the HA link and management.
AGENT_PORT = 8443
# The secondary's address on the HA link (fwconfig.HALinkAddress), until the
# pair's first commit gives the agent the link.
HA_LINK_SECONDARY = "fe80::2/64"
# A secondary string: what the primary needs to add this host as its HA
# secondary (portitor setup --join on the primary). It holds the
# agent's token.
SECONDARY_PREFIX = "portitor-secondary:"
# The secondary's management address and HA link until the pair's first
# commit, when the agent takes them over (it removes the proto 99 route).
HA_NET_UNIT = Path("/etc/systemd/system/portitor-setup-ha.service")
AGENT_APPLIED = Path("/var/lib/portitor/applied.json")
MIN_PASSWORD = 10  # portitor-manager's minimum


def _print(msg: str) -> None:
    print(msg, flush=True)


# Where say() writes: stdout, or the text UI's log while it runs the steps.
output: Callable[[str], None] = _print


def say(msg: str = "") -> None:
    output(msg)


def logfile(msg: str) -> None:
    # Root's only, whatever the umask: it logs command output.
    fd = os.open(LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    with open(fd, "a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%F %T')} {msg}\n")


def run(argv: list[str], *, stdin: str | None = None, check: bool = True, quiet: bool = False, secret: bool = False) -> subprocess.CompletedProcess[str]:
    """secret: stdout holds a secret; only stderr is logged or shown."""
    logfile("$ " + " ".join(argv))
    proc = subprocess.run(argv, input=stdin, capture_output=True, text=True, check=False)
    out = (proc.stderr if secret else proc.stdout + proc.stderr).strip()
    if out:
        logfile(out)
    if check and proc.returncode != 0:
        shown = argv[3:] if argv[0] == "runuser" else argv
        raise RuntimeError(f"{' '.join(shown[:3])} failed ({proc.returncode}):\n{out}")
    if out and not quiet:
        for line in out.splitlines()[-15:]:
            say(f"    {line}")
    return proc


# ---------------------------------------------------------------------------
# answers: the system's choices and the checks of what is typed
# ---------------------------------------------------------------------------


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def perm_addrs() -> dict[str, str]:
    """Each interface's own MAC address (ip's permaddr, shown when another
    is set, as a cluster does), lower case, by name."""
    try:
        links = json.loads(subprocess.run(["ip", "-j", "link", "show"], capture_output=True, text=True).stdout or "[]")
    except (OSError, ValueError):
        return {}
    return {x["ifname"]: x["permaddr"].lower() for x in links if x.get("ifname") and x.get("permaddr")}


def nics() -> list[dict[str, str]]:
    """Physical network interfaces (those with a device behind them); perm
    is the NIC's own MAC address, which stays when it is renamed."""
    out = []
    perm = perm_addrs()
    for d in sorted(Path("/sys/class/net").iterdir()):
        if not (d / "device").exists():
            continue
        driver = (d / "device" / "driver")
        speed = read(d / "speed")
        out.append({
            "name": d.name,
            "mac": read(d / "address"),
            "perm": perm.get(d.name) or read(d / "address").lower(),
            "carrier": read(d / "carrier") == "1",
            "driver": driver.resolve().name if driver.exists() else "",
            "speed": f"{speed} Mb/s" if speed.isdigit() and int(speed) > 0 else "",
        })
    return out


def links_up() -> None:
    # Links must be up to show whether a cable is plugged in.
    for n in nics():
        run(["ip", "link", "set", n["name"], "up"], check=False, quiet=True)
    time.sleep(2)


def offered_dns(nic: str, timeout: float = 4) -> list[str]:
    """The IPv4 DNS servers a DHCP server on nic offers; empty if none answers.

    Sends a DHCPDISCOVER only, so no lease is taken (nothing configures the
    interfaces before the agent runs)."""
    mac = bytes.fromhex(read(Path("/sys/class/net") / nic / "address").replace(":", ""))
    if len(mac) != 6:
        return []
    run(["ip", "link", "set", nic, "up"], check=False, quiet=True)
    xid = secrets.token_bytes(4)
    # BOOTREQUEST, Ethernet, broadcast flag (no address to unicast the offer to).
    msg = (bytes([1, 1, 6, 0]) + xid + b"\0\0\x80\0" + bytes(16) + mac + bytes(10 + 192)
           + bytes.fromhex("63825363") + bytes([53, 1, 1, 55, 3, 1, 3, 6, 255]))
    deadline = time.monotonic() + timeout
    # With no route to the server yet, reverse path filtering (systemd's loose
    # mode) drops its offer as martian.
    rp_filter = Path("/proc/sys/net/ipv4/conf") / nic / "rp_filter"
    saved = read(rp_filter)
    try:
        if saved:
            rp_filter.write_text("0")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, nic.encode())
            s.bind(("", 68))
            s.sendto(msg, ("255.255.255.255", 67))
            while (left := deadline - time.monotonic()) > 0:
                s.settimeout(left)
                pkt = s.recv(1500)
                if len(pkt) < 240 or pkt[0] != 2 or pkt[4:8] != xid or pkt[236:240] != msg[236:240]:
                    continue
                opts, i = {}, 240
                while i + 1 < len(pkt) and pkt[i] != 255:
                    if pkt[i] == 0:
                        i += 1
                        continue
                    opts[pkt[i]] = pkt[i + 2:i + 2 + pkt[i + 1]]
                    i += 2 + pkt[i + 1]
                dns = opts.get(6, b"")
                return [str(ipaddress.IPv4Address(dns[j:j + 4])) for j in range(0, len(dns) - 3, 4)][:3]
    except OSError:
        pass
    finally:
        if saved:
            try:
                rp_filter.write_text(saved)
            except OSError:
                pass
    return []


def check_address(text: str, other: ipaddress.IPv4Interface | None = None) -> ipaddress.IPv4Interface:
    try:
        iface = ipaddress.IPv4Interface(text)
    except ValueError:
        raise ValueError("an IPv4 address with a prefix length, e.g. 192.168.1.1/24") from None
    net = iface.network
    if "/" not in text:
        raise ValueError("add the prefix length, e.g. /24")
    if net.prefixlen < 31 and iface.ip in (net.network_address, net.broadcast_address):
        raise ValueError(f"{iface.ip} is the network or broadcast address of {net}")
    if net.prefixlen > 31:
        raise ValueError("use a prefix length of 31 or less")
    if other and net.overlaps(other.network):
        raise ValueError(f"{net} overlaps {other.network}")
    return iface


def check_gateway(text: str, addr: ipaddress.IPv4Interface) -> ipaddress.IPv4Address:
    try:
        gw = ipaddress.IPv4Address(text)
    except ValueError:
        raise ValueError("an IPv4 address") from None
    if gw not in addr.network or gw == addr.ip:
        raise ValueError(f"must be another address in {addr.network}")
    return gw


def check_mgmt_gateway(text: str, addr: ipaddress.IPv4Interface) -> ipaddress.IPv4Address | None:
    """A gateway, optional (the management one: empty is the other host of the pair
    (the open one forwards for the closed one)."""
    return check_gateway(text, addr) if text.strip() else None


def check_dhcp_range(text: str, addr: ipaddress.IPv4Interface) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]:
    start, sep, end = text.partition("-")
    try:
        if not sep:
            raise ValueError
        r = ipaddress.IPv4Address(start.strip()), ipaddress.IPv4Address(end.strip())
    except ValueError:
        raise ValueError("start-end, e.g. 192.168.1.100-192.168.1.199") from None
    net = addr.network
    for ip in r:
        if ip not in net or (net.prefixlen < 31 and ip in (net.network_address, net.broadcast_address)):
            raise ValueError(f"{ip} is not a host address in {net}")
    if r[0] > r[1]:
        raise ValueError("the start is after the end")
    if r[0] <= addr.ip <= r[1]:
        raise ValueError(f"the range holds the LAN address {addr.ip}")
    return r


def default_dhcp_range(addr: ipaddress.IPv4Interface) -> str:
    """.100-.199 in a /24 or larger, else the upper half; the other half if the LAN address is in it."""
    net, base = addr.network, addr.network.network_address
    if net.prefixlen > 30:
        return ""
    if net.prefixlen <= 24 and not base + 100 <= addr.ip <= base + 199:
        return f"{base + 100}-{base + 199}"
    mid = base + net.num_addresses // 2
    if mid <= addr.ip:
        return f"{base + 1}-{mid - 1}"
    return f"{mid}-{net.broadcast_address - 1}"


def fmt_range(r: tuple | None) -> str:
    return f"{r[0]}-{r[1]}" if r else ""


def parse_dns(answer: str, dhcp: bool = False) -> list[str]:
    """The DNS servers typed; empty (from the DHCP server, at apply) only where dhcp says one is used."""
    if dhcp and not answer.strip():
        return []
    try:
        servers = [str(ipaddress.ip_address(a)) for a in answer.replace(",", " ").split()]
    except ValueError:
        servers = []
    if not 1 <= len(servers) <= 3:
        raise ValueError("one to three IP addresses, separated by spaces")
    return servers


def dhcp_dns_nic(a: dict) -> str:
    """The interface whose DHCP server offers the DNS servers: the DHCP WAN, else the DHCP LAN."""
    if a.get("wan") and not a.get("wan_address"):
        return a["wan"]
    if a.get("lan") and not a.get("address"):
        return a["lan"]
    # portitor-manager's second interface, the portal LAN.
    if a.get("role") == "web" and a.get("portal") and not a.get("portal_address"):
        return a["portal"]
    return ""


def check_web_from(text: str) -> str:
    try:
        return str(ipaddress.IPv4Network(text, strict=False))
    except ValueError:
        raise ValueError("an IPv4 address, or a network with its prefix length") from None


def check_timezone(text: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*", text) and Path("/usr/share/zoneinfo", text).is_file():
        return text
    raise ValueError(f"unknown time zone {text}")


def check_hostname(text: str) -> str:
    """A host name (RFC 1123), optionally with its domain: labels of letters,
    digits and hyphens, 1-63 characters, not starting or ending with a hyphen;
    64 characters in all at most (the kernel's limit). Stored in lower case."""
    name = text.strip().rstrip(".").lower()
    label = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    if len(name) <= 64 and re.fullmatch(rf"{label}(\.{label})*", name) and not name.isdigit():
        return name
    raise ValueError("letters, digits and hyphens, with dots between the parts of a domain "
                     "(portitor or fw1.example.com); a part can't start or end with a hyphen")


def current_hostname() -> str:
    return socket.getfqdn() if "." in socket.getfqdn() else socket.gethostname()


def current_timezone() -> str:
    return run(["timedatectl", "show", "-p", "Timezone", "--value"], check=False, quiet=True).stdout.strip() or "Etc/UTC"


def timezones() -> list[str]:
    """The time zones timedatectl knows, current() among them."""
    zones = run(["timedatectl", "list-timezones"], check=False, quiet=True).stdout.split()
    return zones or ["Etc/UTC"]


def tz_region(zone: str) -> str:
    """Europe for Europe/Stockholm; Etc for a zone without a region (UTC)."""
    return zone.split("/", 1)[0] if "/" in zone else "Etc"


def xkb_layouts() -> dict[str, str]:
    """The XKB layouts, code: name (the "! layout" section of base.lst)."""
    layouts, section = {}, False
    try:
        lines = XKB_RULES.read_text(encoding="utf-8").splitlines()
    except OSError:
        return dict(LAYOUTS)
    for line in lines:
        if line.startswith("!"):
            section = line.split() == ["!", "layout"]
        elif section and line.strip():
            code, _, name = line.strip().partition(" ")
            layouts[code] = name.strip()
    return layouts or dict(LAYOUTS)


def current_layout() -> str:
    m = re.search(r'^XKBLAYOUT="?([^",\s]*)', read(KEYBOARD), re.M)
    return m[1] if m and m[1] else "us"


def set_keyboard(layout: str) -> None:
    """Writes the layout to /etc/default/keyboard and loads it on the console."""
    text = read(KEYBOARD) or 'XKBMODEL="pc105"\nXKBLAYOUT="us"\nXKBVARIANT=""\nXKBOPTIONS=""\nBACKSPACE="guess"'
    # A variant belongs to the old layout.
    values = {"XKBLAYOUT": layout, "XKBVARIANT": ""}
    lines = []
    for line in text.splitlines():
        key = line.partition("=")[0].strip()
        lines.append(f'{key}="{values.pop(key)}"' if key in values else line)
    lines += [f'{k}="{v}"' for k, v in values.items()]
    write(KEYBOARD, "\n".join(lines) + "\n", 0o644)
    if shutil.which("setupcon"):
        # Fails without a console (unattended); the layout then applies at the next boot.
        run(["setupcon", "-k", "--force"], check=False, quiet=True)


def decode_portal(text: str) -> dict:
    """A manager string's contents (portitor-manager checks them again)."""
    text = "".join(text.split())
    if not text.startswith(PORTAL_PREFIX):
        raise ValueError(f"a manager string starts with {PORTAL_PREFIX}")
    raw = text[len(PORTAL_PREFIX):].rstrip("=")
    try:
        d = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    except ValueError:
        raise ValueError("the manager string is damaged; copy it again") from None
    if not isinstance(d, dict) or not all(isinstance(d.get(k), str) and d.get(k) for k in ("name", "url", "fingerprint")):
        raise ValueError("the manager string is incomplete; copy it again")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", d["name"]) or not re.fullmatch(r"https://[\w.:\[\]-]+", d["url"]) \
            or not re.fullmatch(r"[0-9a-f]{64}", d["fingerprint"]):
        raise ValueError("the manager string is damaged; copy it again")
    return d


def secondary_string(a: dict) -> str:
    """Secondary role: what the primary needs to add this host."""
    d = {
        "name": portal_name(a),
        "mgmt": str(a["mgmt_address"]),
        "token": AGENT_TOKEN.read_text(encoding="utf-8").strip(),
        "agent_fingerprint": agent_fingerprint(),
        "config_fingerprint": cert_fingerprint(),
    }
    raw = json.dumps(d, separators=(",", ":")).encode()
    return SECONDARY_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_secondary(text: str) -> dict:
    """A secondary string's contents."""
    text = "".join(text.split())
    if not text.startswith(SECONDARY_PREFIX):
        raise ValueError(f"a secondary string starts with {SECONDARY_PREFIX}")
    raw = text[len(SECONDARY_PREFIX):].rstrip("=")
    try:
        d = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        if not isinstance(d, dict):
            raise ValueError
        d["mgmt"] = ipaddress.IPv4Interface(d["mgmt"])
    except (ValueError, KeyError, TypeError):
        raise ValueError("the secondary string is damaged; copy it again") from None
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", str(d.get("name", ""))) \
            or not re.fullmatch(r"[0-9a-f]{64}", str(d.get("agent_fingerprint", ""))) \
            or not re.fullmatch(r"[0-9a-f]{64}", str(d.get("config_fingerprint", ""))) \
            or not re.fullmatch(r"[A-Za-z0-9_=+/.-]{16,}", str(d.get("token", ""))):
        raise ValueError("the secondary string is damaged; copy it again")
    return d


def agent_fingerprint() -> str:
    """The agent's certificate SHA-256, as portitor-agent init printed it."""
    out = run(["openssl", "x509", "-in", str(ETC / "agent.crt"), "-noout", "-fingerprint", "-sha256"], quiet=True).stdout
    return out.strip().split("=", 1)[-1].replace(":", "").lower()


def api(method: str, path: str, body: object = None) -> object:
    """A portitor-config API request, run as the console admin."""
    argv = config("api", method, path) + ([json.dumps(body)] if body is not None else [])
    out = run(argv, quiet=True).stdout
    return json.loads(out) if out.strip() else None


CONFIG = "/api/config/candidate"


def cfg_path(*steps: str) -> str:
    """A configuration path under /api/config/candidate: "interface=eth1" (the
    host's, the top level), "virtual-firewall=guest" (a virtual firewall's)."""
    return "/".join([CONFIG, *steps])


def entry(name: str, key: str) -> str:
    """A list entry's step, its key percent-encoded."""
    return f"{name}={urllib.parse.quote(key, safe='')}"


def own_firewall() -> dict:
    """The firewall portitor-config here deploys to as its own: the first that is no secondary."""
    fws = [f for f in api("GET", "/api/firewalls") or [] if not f.get("ha_primary_id")]
    if not fws:
        raise RuntimeError("no firewall in portitor-config")
    return min(fws, key=lambda f: f["id"])


def interfaces() -> list:
    """The host's interfaces (the top level's), as the configuration has them."""
    return api("GET", cfg_path("interface") + "?shallow") or []


def ha_interface(nic: str, role: str, address: str = "", gateway: str = "", description: str = "") -> None:
    """Gives nic its HA role and address on the host (merged into the
    interface, made physical when it isn't there). The HA link has none: its
    addresses are IPv6 link-local by node."""
    body = {"cluster-role": role, "enabled": True, "description": description, "cluster-monitor": False}
    if address:
        body["addresses"], body["ipv4-mode"] = [address], "static"
    if role == "management":
        # Empty: the other host of the pair is the gateway.
        body["cluster-gateway"] = gateway or "peer"
    if not any(i.get("name") == nic for i in interfaces()):
        body["type"] = "physical"
    api("PATCH", cfg_path(entry("interface", nic)), body)


def commit(what: str) -> None:
    say(f"    commit: {what}")
    run(config("commit", "--confirm", "300"))
    run(config("confirm"))


def step_ha_primary(a: dict) -> None:
    """Primary role: the HA link and management interfaces, and this host's
    agent and portitor-config at its management address, for the secondary
    and the witness."""
    ha_interface(a["ha_link"], "cluster_link", description="Cluster link")
    ha_interface(a["mgmt"], "management", str(a["mgmt_address"]), str(a["mgmt_gateway"] or ""), "Management")
    # The GUI and SSH from the management network, as from the LAN.
    rules_path = cfg_path("firewall/rules/rule")
    rules = api("GET", rules_path) or []
    if not any(r.get("description") == "management from the management network" for r in rules):
        api("POST", rules_path, {"chain": "input", "action": "accept", "in-interfaces": [a["mgmt"]],
                                 "services": ["portitor-mgmt"], "description": "management from the management network",
                                 "enabled": True})
    fw = own_firewall()
    ip = a["mgmt_address"].ip
    api("PUT", f"/api/firewalls/{fw['id']}", {"agent_url": f"https://{ip}:{AGENT_PORT}",
                                              "config_url": f"https://{ip}:{GUI_PORT}",
                                              "config_fingerprint": cert_fingerprint()})
    commit("the cluster link and management interfaces")


def add_secondary(a: dict, d: dict) -> None:
    """Primary role: adds the host of a secondary string as the HA secondary,
    with its management address, and commits the pair: `portitor-config
    add-secondary` does it (the portal runs the same over SSH)."""
    info = {"name": d["name"], "address": str(d["mgmt"]), "agent_port": AGENT_PORT, "config_port": GUI_PORT,
            "token": d["token"], "agent_fingerprint": d["agent_fingerprint"],
            "config_fingerprint": d["config_fingerprint"]}
    proc = run(config("add-secondary"), stdin=json.dumps(info), check=False, quiet=True)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "portitor-config add-secondary failed").strip())


def join_secondary(a: dict, text: str) -> bool:
    say("==> Add the cluster secondary")
    try:
        d = decode_secondary(text)
        add_secondary(a, d)
    except (ValueError, RuntimeError, OSError) as exc:
        say(f"!!  {exc}")
        return False
    say(f"{d['name']} is the cluster secondary. portitor show cluster on either firewall shows the cluster.")
    return True


def step_ha_network(a: dict) -> None:
    """Secondary role: its management address and HA link until the pair's
    first commit (the agent's then), so the primary reaches its agent."""
    mgmt, ha = a["mgmt"], a["ha_link"]
    # Without a gateway the primary is it, which this host doesn't know yet:
    # no route until the first commit.
    gateway_line = (f"ExecStart=-/usr/sbin/ip route replace default via {a['mgmt_gateway']} dev {mgmt} proto 99\n"
                    if a["mgmt_gateway"] else "")
    write(HA_NET_UNIT, f"""# Written by the Portitor setup: this HA secondary's management address and
# HA link until the pair's first commit, when portitor-agent takes them over.
[Unit]
Description=Portitor HA secondary network until the first commit
Before=portitor-agent.service
ConditionPathExists=!{AGENT_APPLIED}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/ip link set {mgmt} up
ExecStart=/usr/sbin/ip addr replace {a['mgmt_address']} dev {mgmt}
ExecStart=/usr/sbin/ip link set {ha} up
ExecStart=/usr/sbin/ip addr replace {HA_LINK_SECONDARY} dev {ha} nodad
{gateway_line}
[Install]
WantedBy=multi-user.target
""", 0o644)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", HA_NET_UNIT.name])
    run(["systemctl", "restart", HA_NET_UNIT.name])


def step_own_agent(a: dict) -> None:
    """Secondary role: portitor-config's own firewall, its agent, without a
    bootstrap: the primary's configuration replaces this one once the
    pair is committed."""
    run(config("set-agent", "--url", f"https://127.0.0.1:{AGENT_PORT}", "--token-file", "-",
               "--fingerprint", a["fingerprint"]), stdin=AGENT_TOKEN.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# steps
# ---------------------------------------------------------------------------


def write(path: Path, text: str, mode: int, group: str = "root") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".new")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, mode)
    shutil.chown(tmp, "root", group)
    tmp.replace(path)


def config(*args: str) -> list[str]:
    return ["runuser", "-u", WEB_USER, "--", "portitor-config", "-f", str(CONFIG_YAML), *args]


def web_config(*args: str) -> list[str]:
    """portitor-manager's own commands (portitor-manager's configuration), as the service user."""
    return ["runuser", "-u", WEB_USER, "--", "portitor-manager", "-f", str(WEB_YAML), *args]


def step_links(a: dict) -> None:
    # Only the LAN and the WAN stay up; the others are imported as they
    # are, so down.
    keep = (a["lan"], a["wan"], a.get("mgmt", ""), a.get("ha_link", ""), a.get("portal", ""))
    for n in nics():
        if n["name"] not in keep:
            run(["ip", "link", "set", n["name"], "down"], check=False, quiet=True)


def step_nic_names(a: dict) -> None:
    """Names the NICs: a .link file each (portitor-agent nic-name, which
    updates the initramfs), so udev names them at every boot, and the name
    now, before the bootstrap writes the configuration with it. a["nic_names"]
    is the names by MAC address; a retry finds the NICs renamed already."""
    names = a.get("nic_names") or {}
    for n in nics():
        new = names.get(n["mac"].lower())
        if not new:
            continue
        run(["portitor-agent", "nic-name", n["mac"], new])
        old = n["name"]
        if old == new:
            continue
        up = "UP" in json.loads(run(["ip", "-j", "link", "show", "dev", old], quiet=True).stdout or "[{}]")[0].get("flags", [])
        run(["ip", "link", "set", "dev", old, "down"])
        run(["ip", "link", "set", "dev", old, "name", new])
        if up:
            run(["ip", "link", "set", "dev", new, "up"])
        for k in NIC_KEYS:
            if a.get(k) == old:
                a[k] = new
        say(f"    {old} is {new} now")
    save_state(a)


def step_dns(a: dict) -> None:
    dns = a["dns"]
    if not dns:
        # Left empty: what the DHCP server offers, to install with (the agent
        # then follows the lease, step_bootstrap).
        dns = offered_dns(dhcp_dns_nic(a)) or PUBLIC_DNS.split()
    if RESOLV_CONF.is_symlink():
        RESOLV_CONF.unlink()
    write(RESOLV_CONF, "# Written by the Portitor first-boot setup.\n"
          + "".join(f"nameserver {d}\n" for d in dns), 0o644)


def step_keyboard(a: dict) -> None:
    set_keyboard(a["keyboard"])


def step_timezone(a: dict) -> None:
    run(["timedatectl", "set-timezone", a["tz"]])


def step_hostname(a: dict) -> None:
    """The short name in /etc/hostname; /etc/hosts maps 127.0.1.1 to the full
    and the short name, as the Debian installer does."""
    fqdn = a["hostname"]
    short = fqdn.split(".", 1)[0]
    run(["hostnamectl", "set-hostname", short])
    names = f"{fqdn} {short}" if fqdn != short else short
    lines = [ln for ln in read(HOSTS).splitlines() if not ln.startswith("127.0.1.1")]
    i = next((n + 1 for n, ln in enumerate(lines) if ln.startswith("127.0.0.1")), 0)
    lines.insert(i, f"127.0.1.1\t{names}")
    write(HOSTS, "\n".join(lines) + "\n", 0o644)
    # Debian's bashrc puts /etc/debian_chroot before the prompt in brackets,
    # "(primary)admin@portitor:~$", so the hosts of a split or HA setup,
    # which share a host name by default, are told apart. The role is the
    # setup's: a promotion doesn't change it.
    label = PROMPT_LABELS.get(a["role"], "")
    if label:
        write(PROMPT_FILE, label + "\n", 0o644)
    else:
        PROMPT_FILE.unlink(missing_ok=True)


def step_database(a: dict) -> None:
    run(["install", "-d", "-o", WEB_USER, "-g", WEB_GROUP, "-m", "0700", str(CONFIG_DB_DIR)])


def step_cert(a: dict) -> None:
    host = a.get("hostname") or socket.gethostname()
    # fw.home.arpa is the firewall's name in the DNS bootstrap sets up.
    names = [host, host.split(".", 1)[0], "fw", "fw.home.arpa"]
    dns = ",".join(f"DNS:{n}" for n in dict.fromkeys(names))
    # A DHCP LAN has no fixed address to name.
    ips = [str(x.ip) for x in (a["address"], a.get("portal_address")) if x]
    san = ",".join([f"IP:{i}" for i in ips] + [dns])
    run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "3650", "-subj", f"/CN={host}",
        "-addext", f"subjectAltName={san}",
        "-keyout", str(WEB_KEY), "-out", str(WEB_CERT),
    ], quiet=True)
    for f in (WEB_KEY, WEB_CERT):
        os.chmod(f, 0o640)
        shutil.chown(f, "root", WEB_GROUP)


def step_new_cert(a: dict) -> None:
    # The certificate names the LAN address.
    if a["new_cert"]:
        step_cert(a)


def step_config(a: dict) -> None:
    """portitor-config: the firewall's configuration and its GUI on port 443
    (its unit may bind it). Run again, a new certificate only for a new LAN
    address."""
    # A converted manager keeps the certificate its users' browsers know.
    if not (a.get("reconfigure") or a.get("convert")) or a.get("new_cert") or not WEB_CERT.exists():
        step_cert(a)
    # An HA host's portitor-manager is on the management network (its agent accepts
    # only that network), so that is what it trusts to pass the browser's address.
    web_from = a.get("web_from") or (str(a["mgmt_address"].network) if a["role"] in HA_ROLES else "")
    # The manager's host: portitor-manager on this host serves it (step_own_firewall).
    if a["role"] == "web":
        web_from = "127.0.0.1/32"
    proxies = f"[{web_from}]" if web_from else "[]"
    write(CONFIG_YAML, f"""# /etc/portitor/config.yaml - written by the first-boot setup.
# portitor-config runs on the firewall; the ruleset lets the LAN reach it.
bind: ":{config_port(a)}"
tls_cert: {WEB_CERT}
tls_key: {WEB_KEY}
jwt_secret: "{secrets.token_urlsafe(32)}"
# portitor-manager serving this GUI too: the browser's address it passes on.
trusted_proxies: {proxies}

db:
  path: {CONFIG_DB_DIR}/portitor.db
""", 0o640, WEB_GROUP)
    OLD_WEB_DROPIN.unlink(missing_ok=True)
    run(["systemctl", "daemon-reload"])
    run(config("migrate"))


def step_portal_config(a: dict) -> None:
    """portitor-manager, its firewalls added with manager strings. The
    manager's host shares portitor-config's certificate (step_config made
    it); an old portal-only host (no portitor-config) makes it here."""
    if not hosts_firewall(a) or not WEB_CERT.exists():
        step_cert(a)
    # The manager's host: the certificate chosen under Settings in its own
    # GUI (portitor-config keeps it there), tls_cert while none is.
    follow = ""
    if hosts_firewall(a):
        follow = ("# The certificate chosen under Settings in this host's GUI, while there is one.\n"
                  f"tls_follow: {CONFIG_DB_DIR}/tls-certificate.pem\n"
                  "# This host's own configuration, which cluster access writes NAT rules into.\n"
                  f"host_config: {CONFIG_YAML}\n")
    # What it needs to start; the firewalls, witness strings and users are
    # its configuration (data_dir, changed by portitor-manager's commands).
    write(WEB_YAML, f"""# /etc/portitor/manager.yaml - written by the first-boot setup.
# portitor-manager: the portal to the firewalls' GUIs (portitor setup --join
# adds one). Its configuration is in {WEB_DATA}.
bind: ":{GUI_PORT}"
tls_cert: {WEB_CERT}
tls_key: {WEB_KEY}
{follow}data_dir: {WEB_DATA}
""", 0o640, WEB_GROUP)
    run(["install", "-d", "-o", WEB_USER, "-g", WEB_GROUP, "-m", "0750", str(WEB_DATA)])
    run(["systemctl", "daemon-reload"])


def add_portal_firewall(d: dict) -> None:
    """portitor-manager only: serves the firewall of a portal string, in place of
    one of the same name (portitor-manager's configuration: a commit)."""
    run(web_config("add-firewall", d["name"], d["url"], "--fingerprint", d["fingerprint"],
                   "--description", "Added by portitor setup --join"))


def step_console_password(a: dict) -> None:
    """First of the steps, so a later one that fails leaves a login to retry from."""
    if a["password"]:
        run(["chpasswd"], stdin=f"{CONSOLE_USER}:{a['password']}\n", quiet=True)


def step_users(a: dict) -> None:
    # tshark (dumpcap) captures without sudo for the wireshark group.
    run(["debconf-set-selections"], stdin="wireshark-common wireshark-common/install-setuid boolean true\n")
    run(["dpkg-reconfigure", "-f", "noninteractive", "wireshark-common"])
    run(["usermod", "-aG", "wireshark", CONSOLE_USER])
    if not a["password"]:
        return
    # The portal has users of its own (each firewall has its own too); the
    # manager's host has both, with the same password.
    if a["role"] == "web":
        run(web_config("createadmin", GUI_USER), stdin=a["password"] + "\n")
    if a["role"] != "web" or hosts_firewall(a):
        run(config("createadmin", GUI_USER), stdin=a["password"] + "\n")


def agent_init(a: dict) -> None:
    """Makes the agent's token and certificate, or keeps them; sets a["fingerprint"]."""
    hosts = ["127.0.0.1", "localhost"]
    if a.get("mgmt_address"):
        hosts.append(str(a["mgmt_address"].ip))
    # The output holds the agent's token.
    out = run(["portitor-agent", "init", *[x for h in hosts for x in ("--host", h)]], secret=True).stdout
    m = re.search(r"^fingerprint:\s*([0-9a-f]{64})\s*$", out, re.M)
    if not m:
        raise RuntimeError("no fingerprint in the output of portitor-agent init")
    a["fingerprint"] = m[1]


def step_agent(a: dict) -> None:
    agent_init(a)
    step_agent_config(a)


def step_agent_config(a: dict) -> None:
    if a["role"] in HA_ROLES:
        # An HA pair's agents reach each other over the HA link and
        # management, and the witness over management: see docs/cluster.md.
        head = ("# portitor-config on this host, the HA peer and the witness are its clients.\n"
                f'listen: ":{AGENT_PORT}"')
        # The peer's heartbeats over the HA link carry the pair's secret,
        # which allow_from doesn't apply to.
        allow = ["127.0.0.1/32", str(a["mgmt_address"].network)]
    else:
        head = f"""# portitor-config runs on this host and is the only client of the API.
listen: {AGENT_LISTEN}"""
        allow = ["127.0.0.1/32"]
    allow_lines = "".join(f"  - {x}\n" for x in allow)
    write(AGENT_YAML, f"""# /etc/portitor/agent.yaml - written by the first-boot setup.
{head}
token_file: {ETC}/agent.token
tls_cert: {ETC}/agent.crt
tls_key: {ETC}/agent.key
allow_from:
{allow_lines}console_user: {CONSOLE_USER}
""", 0o600)
    run(["systemctl", "enable", "portitor-agent.service"])
    # The boot-time policy, from the next boot: closed until the agent has
    # applied (anti-lockout from allow_from above).
    run(["systemctl", "enable", "portitor-early.service"])
    run(["systemctl", "restart", "portitor-agent.service"])
    # SSH is open from the LAN (the portitor-mgmt service).
    run(["systemctl", "enable", "--now", "ssh.service"])


def step_no_lan_unit(a: dict) -> None:
    """The agent-only firewall's LAN unit, from before portitor-config: the
    firewall configures its LAN itself now."""
    if LAN_UNIT.exists():
        run(["systemctl", "disable", LAN_UNIT.name], check=False, quiet=True)
        LAN_UNIT.unlink()
        run(["systemctl", "daemon-reload"])


def cert_fingerprint() -> str:
    out = run(["openssl", "x509", "-in", str(WEB_CERT), "-noout", "-fingerprint", "-sha256"], quiet=True).stdout
    return out.strip().split("=", 1)[-1].replace(":", "").lower()


def portal_name(a: dict) -> str:
    """The short host name, a valid firewall name (check_hostname)."""
    return a["hostname"].split(".", 1)[0]


def gui_ip(a: dict):
    """The address portitor-manager reaches this host's GUI on: an HA host's management
    address (its LAN is traffic, and the standby's is closed), else the LAN's."""
    return a["mgmt_address"].ip if a["role"] in HA_ROLES else a["address"].ip


def portal_string(a: dict) -> str:
    """What portitor-manager needs to serve this host's GUI (an agent or an HA host)."""
    d = {"name": portal_name(a), "url": f"https://{gui_ip(a)}:{GUI_PORT}", "fingerprint": cert_fingerprint()}
    raw = json.dumps(d, separators=(",", ":")).encode()
    return PORTAL_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def step_host_network(a: dict) -> None:
    """portitor-manager only: no agent configures this host, ifupdown does."""
    nic = a["lan"]
    portal = a.get("portal") or ""
    # One default gateway, on the management interface or the portal LAN
    # (a static one in its stanza, or its DHCP lease's). A DHCP interface
    # that doesn't carry it has the lease's default route removed.
    via = "portal" if portal and a.get("gateway_on") == "portal" else "lan"

    def iface_stanza(name: str, address, gateway, mine: bool) -> str:
        if address:
            out = f"iface {name} inet static\n    address {address}\n"
            return out + (f"    gateway {gateway}\n" if gateway and mine else "")
        out = f"iface {name} inet dhcp\n"
        if not mine:
            out += f"    metric 200\n    post-up ip route del default dev {name} || true\n"
        return out

    stanza = iface_stanza(nic, a["address"], a["gateway"], via == "lan")
    if portal:
        stanza += f"\nauto {portal}\n"
        stanza += iface_stanza(portal, a.get("portal_address"), a.get("portal_gateway"), via == "portal")
    # The old configuration (run again), then a clean slate.
    run(["ifdown", "--force", "-a"], check=False, quiet=True)
    for n in nics():
        run(["ip", "addr", "flush", "dev", n["name"]], check=False, quiet=True)
        if n["name"] not in (nic, portal):
            run(["ip", "link", "set", n["name"], "down"], check=False, quiet=True)
    write(NET_INTERFACES, f"""# Written by the Portitor setup: portitor-manager only; no agent runs here.
auto lo
iface lo inet loopback

auto {nic}
{stanza}""", 0o644)
    # ifdown -a took lo down too.
    run(["ifup", "lo", nic] + ([portal] if portal else []))


def step_no_agent(a: dict) -> None:
    run(["systemctl", "disable", "--now", "portitor-agent.service"])
    run(["systemctl", "disable", "portitor-early.service"], check=False, quiet=True)


def step_own_firewall(a: dict) -> None:
    """The manager's host: portitor-manager serves the host's own GUI as a
    firewall named after the host (dev/design-manager-host.md, part 2)."""
    run(web_config("add-firewall", portal_name(a), f"https://127.0.0.1:{MANAGER_CONFIG_PORT}",
                   "--fingerprint", cert_fingerprint(), "--description", "This host (portitor-manager's)"))


def join(a: dict, text: str) -> bool:
    """portitor-manager only: serves the firewall of the manager string."""
    say("==> Serve the firewall's GUI")
    try:
        d = decode_portal(text)
        if hosts_firewall() and d["name"] == socket.gethostname().split(".", 1)[0]:
            raise ValueError(f"{d['name']} is this host's own name; give the firewall another host name")
        add_portal_firewall(d)
        run(["systemctl", "restart", "portitor-manager.service"])
        run(["portitor-manager", "-f", str(WEB_YAML), "check"], check=False)
    except (ValueError, RuntimeError, OSError) as exc:
        say(f"!!  {exc}")
        return False
    say(f"portitor-manager serves firewall {d['name']} at /fw/{d['name']}/ (portitor-config {d['url']}).")
    return True


def route_from(a: dict) -> str:
    """lan when the DHCP LAN takes the default route instead of the DHCP WAN, else wan."""
    both = a["wan"] and not a["address"] and not a["wan_address"]
    return "lan" if both and a.get("default_route") == "lan" else "wan"


def manager_bootstrap_args(a: dict) -> list[str]:
    """bootstrap's manager profile: portitor-manager's port opened, no WAN,
    DHCP server or DNS; a cluster's manager has the users' LAN as its portal
    LAN, its own LAN being the management network. One interface has the
    default gateway."""
    out = ["--manager-port", str(GUI_PORT)]
    on_portal = bool(a.get("portal")) and a.get("gateway_on") == "portal"
    if a.get("portal"):
        out += ["--portal", a["portal"], "--portal-address", str(a.get("portal_address") or "dhcp"),
                "--default-route", "portal" if on_portal else "lan"]
    gw = a.get("portal_gateway") if on_portal else a["gateway"]
    if gw:
        out += ["--gateway", str(gw)]
    return out


def step_bootstrap(a: dict) -> None:
    argv = config("bootstrap", "--lan", a["lan"], "--address", str(a["address"] or "dhcp"), "--gui-port", str(config_port(a)))
    if a["role"] == "web":
        argv += manager_bootstrap_args(a)
    elif a.get("dhcp_range"):
        argv += ["--dhcp-range", fmt_range(a["dhcp_range"])]
    if a["wan"]:
        argv += ["--wan", a["wan"]]
    if a["wan_address"]:
        argv += ["--wan-address", str(a["wan_address"])]
    if a["gateway"] and a["role"] != "web":
        argv += ["--gateway", str(a["gateway"])]
    if route_from(a) == "lan" and a["role"] != "web":
        argv += ["--default-route", "lan"]
    # The firewall's own resolver is the agent's from here: these servers, or
    # (empty) the DHCP lease's, which it follows as the lease changes.
    if a["dns"]:
        argv += ["--dns", " ".join(a["dns"])]
    else:
        argv.append("--dns-from-dhcp")
    if a.get("reconfigure"):
        # The agent settings stay as they are.
        argv.append("--reconfigure")
        run(argv)
        return
    # The token file is root's; the web user reads it from stdin.
    argv += [
        "--agent-url", f"https://{AGENT_LISTEN}",
        "--agent-token-file", "-",
        "--agent-fingerprint", a["fingerprint"],
    ]
    proc = run(argv, stdin=AGENT_TOKEN.read_text(encoding="utf-8"), check=False)
    if proc.returncode != 0 and "deployed already" not in proc.stdout + proc.stderr:
        raise RuntimeError("portitor-config bootstrap failed (see above)")


def step_web(a: dict) -> None:
    """Starts the GUI: portitor-config on a firewall; on the manager's host
    portitor-manager too (an old portal-only host: portitor-manager alone)."""
    if a["role"] != "web":
        start_gui("portitor-config", GUI_PORT, "/api/version", stop="portitor-manager")
        return
    if hosts_firewall(a):
        start_gui("portitor-config", MANAGER_CONFIG_PORT, "/api/version")
        start_gui("portitor-manager", GUI_PORT, "/")
    else:
        start_gui("portitor-manager", GUI_PORT, "/", stop="portitor-config")


def start_gui(unit: str, port: int, path: str, stop: str = "") -> None:
    """Enables and restarts unit and waits for it to answer on port; stops
    the unit stop, which this host doesn't run."""
    if stop:
        run(["systemctl", "disable", "--now", f"{stop}.service"], check=False, quiet=True)
    run(["systemctl", "enable", f"{unit}.service"])
    run(["systemctl", "restart", f"{unit}.service"])
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for _ in range(30):
        try:
            urllib.request.urlopen(f"https://127.0.0.1:{port}{path}", context=ctx, timeout=10).close()
            return
        except OSError:
            time.sleep(1)
    raise RuntimeError(f"{unit} does not answer; see journalctl -u {unit}")


def dhcp_address(nic: str, wait: int = 30) -> str:
    """The IPv4 address the agent's DHCP client got on nic; empty if none yet."""
    for _ in range(wait):
        out = run(["ip", "-j", "-4", "addr", "show", "dev", nic], check=False, quiet=True).stdout
        try:
            addrs = [x["local"] for link in json.loads(out or "[]") for x in link.get("addr_info", [])]
        except (ValueError, KeyError, TypeError):
            addrs = []
        if addrs:
            return addrs[0]
        time.sleep(1)
    return ""


def step_issue(a: dict) -> None:
    fp = run(["openssl", "x509", "-in", str(WEB_CERT), "-noout", "-fingerprint", "-sha256"], quiet=True).stdout
    fp = fp.strip().split("=", 1)[-1]
    # The portal's users browse it on the portal LAN, if it has one.
    nic, addr = (a["portal"], a.get("portal_address")) if a.get("portal") else (a["lan"], a["address"])
    if addr:
        host = issue_host = str(addr.ip)
    else:
        # agetty shows the current address.
        host = dhcp_address(nic) or f"<the DHCP address of {nic}>"
        issue_host = "\\4{" + nic + "}"
    a["url"], a["cert_fp"] = f"https://{host}/", fp
    write(ISSUE, f"""Portitor firewall. GUI: https://{issue_host}/ (user {GUI_USER})
Certificate SHA-256: {fp}

""", 0o644)


# The first setup, by role.
STEPS = [
    ("Console password", step_console_password),
    ("Keyboard layout", step_keyboard),
    ("Interface names", step_nic_names),
    ("Interfaces", step_links),
    ("DNS servers", step_dns),
    ("Time zone", step_timezone),
    ("Host name", step_hostname),
    ("Database", step_database),
    ("portitor-config configuration", step_config),
    ("Users", step_users),
    ("portitor-agent", step_agent),
    ("Deploy the LAN and WAN configuration", step_bootstrap),
    ("Start portitor-config", step_web),
    ("Login screen", step_issue),
]

# The manager's host: a firewall (agent and portitor-config, the manager
# profile of bootstrap) with portitor-manager (dev/design-manager-host.md).
WEB_STEPS = [
    ("Console password", step_console_password),
    ("Keyboard layout", step_keyboard),
    ("Interfaces", step_links),
    ("DNS servers", step_dns),
    ("Time zone", step_timezone),
    ("Host name", step_hostname),
    ("Database", step_database),
    ("portitor-config configuration", step_config),
    ("portitor-manager configuration", step_portal_config),
    ("Users", step_users),
    ("portitor-agent", step_agent),
    ("Deploy the host's configuration", step_bootstrap),
    ("This host in portitor-manager", step_own_firewall),
    ("Start portitor-config and portitor-manager", step_web),
    ("Login screen", step_issue),
]

# Run again: the network only.
RECONFIGURE_STEPS = [
    ("Console password", step_console_password),
    ("Old LAN unit", step_no_lan_unit),
    ("Keyboard layout", step_keyboard),
    ("DNS servers", step_dns),
    ("Time zone", step_timezone),
    ("Host name", step_hostname),
    ("portitor-config configuration", step_config),
    ("Users", step_users),
    ("Deploy the LAN and WAN configuration", step_bootstrap),
    ("Restart portitor-config", step_web),
    ("Login screen", step_issue),
]

MANAGER_RECONFIGURE_STEPS = [
    ("Console password", step_console_password),
    ("Keyboard layout", step_keyboard),
    ("DNS servers", step_dns),
    ("Time zone", step_timezone),
    ("Host name", step_hostname),
    ("portitor-config configuration", step_config),
    ("Users", step_users),
    ("Deploy the host's configuration", step_bootstrap),
    ("This host in portitor-manager", step_own_firewall),
    ("Restart portitor-config and portitor-manager", step_web),
    ("Login screen", step_issue),
]

def step_config_admin(a: dict) -> None:
    """A converted manager: the host GUI's user (portitor-manager's are kept)."""
    run(config("createadmin", GUI_USER), stdin=a["password"] + "\n")


def step_ifupdown_handover(a: dict) -> None:
    """A converted manager: ifupdown gives its interfaces to the agent. Their
    addresses stay until the bootstrap sets the same ones; ifupdown's DHCP
    clients are stopped after it (step_stop_dhcp_clients), so the host stays
    reachable."""
    write(NET_INTERFACES, """# The Portitor agent configures every other interface.
auto lo
iface lo inet loopback
""", 0o644)


def step_stop_dhcp_clients(a: dict) -> None:
    """A converted manager: the agent's DHCP client has the interfaces now;
    ifupdown's would be a second one."""
    for nic in (a["lan"], a.get("portal") or ""):
        if nic:
            for prog in ("dhclient", "dhcpcd"):
                run(["pkill", "-f", f"^[^ ]*{prog} .*\\b{re.escape(nic)}\\b"], check=False, quiet=True)


# A manager-only host installed before 1.2 (no portitor-config) made the
# manager's host: --convert-manager, with the answers it was set up with.
CONVERT_STEPS = [
    ("Database", step_database),
    ("portitor-config configuration", step_config),
    ("portitor-manager configuration", step_portal_config),
    ("portitor-agent", step_agent),
    ("Hand the interfaces to the agent", step_ifupdown_handover),
    ("Deploy the host's configuration", step_bootstrap),
    ("Stop ifupdown's DHCP clients", step_stop_dhcp_clients),
    ("The host's GUI user", step_config_admin),
    ("This host in portitor-manager", step_own_firewall),
    ("Start portitor-config and portitor-manager", step_web),
    ("Login screen", step_issue),
]


def hosts_firewall(a: dict | None = None) -> bool:
    """True when the manager's host is a firewall too (dev/design-manager-host.md):
    while the first boot or --convert-manager sets it up, and after, when its
    agent is enabled. An old portal-only host has the agent disabled; its
    config.yaml proves nothing, since every ISO install has one."""
    if not DONE.exists() or (a or {}).get("convert"):
        return True
    return run(["systemctl", "is-enabled", "--quiet", "portitor-agent.service"], check=False, quiet=True).returncode == 0


def convert_manager(state: dict) -> int:
    """Makes an old manager-only host the manager's host
    (dev/design-manager-host.md, part 6)."""
    if (state.get("role") or "") != "web" or not DONE.exists():
        say("--convert-manager is for a machine set up from the ISO as the manager")
        return 1
    if hosts_firewall():
        say("This manager's host runs its own firewall already.")
        return 1
    def version(prog: str) -> str:
        out = run([prog, "--version"], check=False, quiet=True).stdout
        words = out.split()
        return words[-1] if words else ""
    if not version("portitor-agent") or version("portitor-agent") != version("portitor-manager"):
        say("portitor-agent and portitor-manager are of different releases; update this host with "
            "install.py first (it updates the idle agent too).")
        return 1
    a = {**answers_of(state), "role": "web", "convert": True, "wan": "", "wan_address": None,
         "hostname": state.get("hostname") or current_hostname()}
    say("""This makes the manager's host a firewall too: the agent configures its
interfaces (the same addresses), its ruleset lets in only SSH, ping and the two
GUIs, and its own GUI is on port 8444. Run it from the console: the network is
handed over while it runs.""")
    while True:
        pw = getpass.getpass(f"Password for the host GUI's user {GUI_USER}: ")
        if len(pw) < MIN_PASSWORD:
            say(f"At least {MIN_PASSWORD} characters.")
        elif pw != getpass.getpass("Again: "):
            say("They differ.")
        else:
            break
    a["password"] = pw
    for title, fn in CONVERT_STEPS:
        if not run_step(a, title, fn):
            say("Fix it and run portitor setup --convert-manager again.")
            return 1
    say(f"Done. portitor-manager: {a['url']}  This host's GUI: port {MANAGER_CONFIG_PORT}, or from portitor-manager.")
    return 0


# A portal-only host installed before the manager's host ran the agent
# (no portitor-config): ifupdown has its network.
WEB_RECONFIGURE_STEPS = [
    ("Console password", step_console_password),
    ("Keyboard layout", step_keyboard),
    ("Network", step_host_network),
    ("DNS servers", step_dns),
    ("Time zone", step_timezone),
    ("Host name", step_hostname),
    ("GUI certificate", step_new_cert),
    ("Users", step_users),
    ("Restart portitor-manager", step_web),
    ("Login screen", step_issue),
]

# The primary is the firewall, with its HA link and management.
PRIMARY_STEPS = STEPS[:-2] + [("Cluster link and management", step_ha_primary)] + STEPS[-2:]

# The secondary: its two links and its agent; the primary configures the rest.
SECONDARY_STEPS = [
    ("Console password", step_console_password),
    ("Keyboard layout", step_keyboard),
    ("Interface names", step_nic_names),
    ("Interfaces", step_links),
    ("Cluster link and management", step_ha_network),
    ("DNS servers", step_dns),
    ("Time zone", step_timezone),
    ("Host name", step_hostname),
    ("Database", step_database),
    ("portitor-config configuration", step_config),
    ("Users", step_users),
    ("portitor-agent", step_agent),
    ("portitor-config's agent", step_own_agent),
    ("Start portitor-config", step_web),
    ("Login screen", step_issue),
]

SECONDARY_RECONFIGURE_STEPS = [
    ("Console password", step_console_password),
    ("Keyboard layout", step_keyboard),
    ("DNS servers", step_dns),
    ("Time zone", step_timezone),
    ("Host name", step_hostname),
    ("Users", step_users),
]

# The agent role is the firewall's, with a portal string at the end.
FIRST_STEPS = {"both": STEPS, "agent": STEPS, "web": WEB_STEPS, "primary": PRIMARY_STEPS, "secondary": SECONDARY_STEPS}
RECONFIGURE = {"both": RECONFIGURE_STEPS, "agent": RECONFIGURE_STEPS, "web": MANAGER_RECONFIGURE_STEPS,
               "primary": RECONFIGURE_STEPS, "secondary": SECONDARY_RECONFIGURE_STEPS}


def reconfigure_steps(role: str) -> list:
    """The steps run again: an old portal-only host's are its own."""
    if role == "web" and not hosts_firewall():
        return WEB_RECONFIGURE_STEPS
    return RECONFIGURE[role]


def read_answers() -> dict:
    """The answers file (unattended test installs)."""
    raw = {}
    for line in ANSWERS.read_text(encoding="utf-8").splitlines():
        k, sep, v = line.partition(":")
        if sep and not line.lstrip().startswith("#"):
            raw[k.strip()] = v.strip()

    def nic(key: str) -> str:
        for n in nics():
            if raw.get(key, "").lower() in (n["name"], n["mac"].lower()):
                return n["name"]
        raise RuntimeError(f"{ANSWERS}: no {key} interface {raw.get(key)!r}")

    keyboard = raw.get("keyboard") or current_layout()
    if keyboard not in xkb_layouts():
        raise RuntimeError(f"{ANSWERS}: no keyboard layout {keyboard!r}")
    role = raw.get("role") or "both"
    if role == "manager":
        role = "web"  # the manager's role is "web" in the answers
    cluster = role == "web" and raw.get("cluster", "").lower() in ("yes", "true", "1")
    if role not in dict(ROLES):
        raise RuntimeError(f"{ANSWERS}: no role {role!r}")

    ha = role in HA_ROLES
    a = {
        "role": role,
        "cluster": cluster,
        "lan": nic("lan") if role != "secondary" else "",
        "address": (None if role == "secondary" or raw["address"].lower() == "dhcp"
                    else ipaddress.IPv4Interface(raw["address"])),
        "wan": nic("wan") if raw.get("wan") and role != "web" else "",
        "wan_address": ipaddress.IPv4Interface(raw["wan_address"]) if raw.get("wan_address") and role != "web" else None,
        "gateway": ipaddress.IPv4Address(raw["gateway"]) if raw.get("gateway") else None,
        "dhcp_range": None,
        "default_route": raw.get("default_route") or "wan",
        "dns": parse_dns(raw.get("dns") or "", True),
        "password": raw["password"],
        "tz": raw.get("timezone") or "Etc/UTC",
        "hostname": check_hostname(raw.get("hostname") or "portitor"),
        "keyboard": keyboard,
        "web_from": "",
        "join": raw.get("join", ""),
        "mgmt": nic("mgmt") if ha else "",
        "mgmt_address": ipaddress.IPv4Interface(raw["mgmt_address"]) if ha else None,
        "mgmt_gateway": ipaddress.IPv4Address(raw["mgmt_gateway"]) if ha and raw.get("mgmt_gateway") else None,
        "ha_link": nic("ha_link") if ha else "",
        "portal": nic("portal") if raw.get("portal") and cluster else "",
        "portal_address": (ipaddress.IPv4Interface(raw["portal_address"])
                           if raw.get("portal_address") and cluster else None),
        "portal_gateway": (ipaddress.IPv4Address(raw["portal_gateway"])
                           if raw.get("portal_gateway") and cluster else None),
        "gateway_on": "portal" if raw.get("gateway_on") == "portal" and raw.get("portal") and cluster else "lan",
    }
    # names: yes (the roles' proposals: wan, lan, mgmt, cluster) and/or
    # KEY=NAME pairs, KEY a role or a MAC address (a cluster secondary's
    # traffic NICs: 52:54:00:00:04:01=wan); absent, the NICs keep the
    # kernel's names.
    a["nic_names"] = {}
    if raw.get("names") and role != "web":
        macs = {n["name"]: n["mac"].lower() for n in nics()}
        known = set(macs.values())
        for word in raw["names"].split():
            pairs = ([(k, v) for k, v in NIC_NAME_PROPOSALS.items() if a.get(k)]
                     if word.lower() in ("yes", "true", "1") else [tuple(word.split("=", 1))])
            for k, name in pairs:
                if k in NIC_NAME_PROPOSALS:
                    if not a.get(k):
                        continue
                    mac = macs[a[k]]
                elif k.lower() in known:
                    mac = k.lower()
                else:
                    raise RuntimeError(f"{ANSWERS}: names: {word}: neither a role nor a NIC's MAC address")
                try:
                    a["nic_names"][mac] = check_nic_name(name)
                except ValueError as exc:
                    raise RuntimeError(f"{ANSWERS}: names: {k}={name}: {exc}") from None
    if a["gateway_on"] == "portal":
        a["gateway"] = None
    else:
        a["portal_gateway"] = None
    if role == "secondary":
        a["wan"], a["wan_address"] = "", None
        a["lan"], a["address"], a["gateway"] = a["mgmt"], a["mgmt_address"], a["mgmt_gateway"]
    if not a["dns"] and not dhcp_dns_nic(a):
        a["dns"] = parse_dns(PUBLIC_DNS)
    if a["join"] and role == "primary":
        decode_secondary(a["join"])
    if role == "agent":
        if not a["address"]:
            raise RuntimeError(f"{ANSWERS}: the agent-only firewall needs a static LAN address")
        a["web_from"] = str(ipaddress.IPv4Network(raw.get("web_from") or a["address"].network, strict=False))
    if a["default_route"] not in ("lan", "wan"):
        raise RuntimeError(f"{ANSWERS}: default_route: lan or wan")
    if a["default_route"] == "lan" and (a["address"] or not a["wan"] or a["wan_address"]):
        raise RuntimeError(f"{ANSWERS}: default_route lan needs DHCP on both the LAN and the WAN")
    if raw.get("dhcp_range") and role != "web":
        if not a["address"]:
            raise RuntimeError(f"{ANSWERS}: a DHCP server needs a static LAN address")
        try:
            a["dhcp_range"] = check_dhcp_range(raw["dhcp_range"], a["address"])
        except ValueError as exc:
            raise RuntimeError(f"{ANSWERS}: dhcp_range: {exc}") from None
    if a["join"] and role == "web":
        decode_portal(a["join"])
    return a


def load_state() -> dict:
    """The last answers, as strings; empty if there are none. The roles'
    interfaces are named as they are now (resolve_nics)."""
    try:
        state = json.loads(SETUP_STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(state, dict):
        return {}
    present = [{**n, "kernel": udev_names(n["name"])} for n in nics()]
    return resolve_nics(state, present, load_nic_names())


def udev_names(nic: str) -> list[str]:
    """The names udev would give the NIC (ID_NET_NAME_*: ens18, enp0s18,
    ...), which a rename leaves as they are."""
    try:
        out = subprocess.run(["udevadm", "info", "-q", "property", f"/sys/class/net/{nic}"],
                             capture_output=True, text=True).stdout
    except OSError:
        return []
    return [v for k, _, v in (line.partition("=") for line in out.splitlines()) if k.startswith("ID_NET_NAME_") and v]


def load_nic_names() -> list[dict]:
    """The agent's nic-names.json; none when it can't be read."""
    try:
        names = json.loads(NIC_NAMES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [n for n in names if isinstance(n, dict)] if isinstance(names, list) else []


def resolve_nics(state: dict, present: list[dict], agent_names: list[dict]) -> dict:
    """The state with each role's interface named as it is now: a NIC
    renamed since the setup (the firewall's rename-nic action) is found by
    its MAC address (<role>_mac), or, in a state from before those, by the
    agent's names of it (its last two) or by the name udev would give it
    (present's "kernel", the setup's name when it kept the kernel's). A role whose NIC is gone is left without one and
    listed in "missing_nics"."""
    out = dict(state)
    by_perm = {n["perm"]: n["name"] for n in present}
    names = {n["name"] for n in present}
    missing = []
    for k in NIC_KEYS:
        old = state.get(k) or ""
        if not old:
            continue
        mac = (state.get(f"{k}_mac") or "").lower()
        if not mac:
            mac = next((str(e.get("mac", "")).lower() for e in agent_names
                        if old == e.get("name") or old in (e.get("names") or [])), "")
        # A NIC known by its address is that one alone: its old name may be another's now.
        if mac:
            name = by_perm.get(mac, "")
        elif old in names:
            name = old
        else:
            name = next((n["name"] for n in present if old in (n.get("kernel") or [])), "")
        if not name:
            missing.append(old)
        out[k] = name
        out[f"{k}_mac"] = next((n["perm"] for n in present if n["name"] == name), "") if name else ""
    out["missing_nics"] = missing
    return out


def state_of(a: dict) -> dict:
    """The answers as strings, without the password; a DHCP LAN is "dhcp"."""
    state = {k: str(a[k]) if a.get(k) else "" for k in ("role", "lan", "wan", "wan_address", "gateway", "tz", "hostname", "keyboard", "web_from",
                                                         "mgmt", "mgmt_address", "mgmt_gateway", "ha_link", "portal", "portal_address",
                                                         "portal_gateway")}
    state["address"] = str(a["address"] or "dhcp")
    state["dns"] = " ".join(a["dns"])
    state["dhcp_range"] = fmt_range(a.get("dhcp_range"))
    state["default_route"] = route_from(a)
    state["gateway_on"] = a.get("gateway_on") or "lan"
    state["cluster"] = manager_cluster(a)
    # By MAC address too, so a NIC renamed later is found (resolve_nics).
    perm = {n["name"]: n["perm"] for n in nics()}
    for k in NIC_KEYS:
        state[f"{k}_mac"] = perm.get(state[k], "") if state[k] else ""
    return state


def answers_of(state: dict) -> dict:
    """The network answers from state (the agent-only firewall run again)."""
    def iface(k: str) -> ipaddress.IPv4Interface | None:
        v = state.get(k, "")
        return ipaddress.IPv4Interface(v) if v and v != "dhcp" else None
    return {
        "lan": state.get("lan", ""), "address": iface("address"),
        "wan": state.get("wan", ""), "wan_address": iface("wan_address"),
        "gateway": ipaddress.IPv4Address(state["gateway"]) if state.get("gateway") else None,
        "dns": parse_dns(state.get("dns") or "", True),
        "mgmt": state.get("mgmt", ""), "mgmt_address": iface("mgmt_address"),
        "mgmt_gateway": ipaddress.IPv4Address(state["mgmt_gateway"]) if state.get("mgmt_gateway") else None,
        "ha_link": state.get("ha_link", ""),
        "portal": state.get("portal", ""), "portal_address": iface("portal_address"),
        "portal_gateway": ipaddress.IPv4Address(state["portal_gateway"]) if state.get("portal_gateway") else None,
        "gateway_on": state.get("gateway_on") or "lan",
        "cluster": bool(state.get("cluster")),
    }


def save_state(a: dict) -> None:
    write(SETUP_STATE, json.dumps(state_of(a), indent=2) + "\n", 0o600)


def run_step(a: dict, title: str, fn: Callable[[dict], None]) -> bool:
    say(f"==> {title}")
    try:
        fn(a)
        return True
    except Exception as exc:  # noqa: BLE001 - shown to the operator, who may retry
        logfile(f"FAILED: {exc}")
        say(f"!!  {exc}")
        say(f"    (log: {LOG})")
        return False


def finish(a: dict) -> None:
    """The steps have all run: the setup is done."""
    save_state(a)
    DONE.parent.mkdir(parents=True, exist_ok=True)
    DONE.touch()
    ANSWERS.unlink(missing_ok=True)


def nic_label(name: str) -> str:
    """ens18 (52:54:00:12:34:56)"""
    mac = next((n["mac"] for n in nics() if n["name"] == name), "")
    return f"{name} ({mac})" if mac else name


def summary(a: dict) -> list[str]:
    _, _, label, text = CHOICES[choice_of(a["role"], manager_cluster(a))]
    out = [f"Runs            {label}: {text}"]
    if a["role"] == "secondary":
        out += [f"Management      {nic_label(a['mgmt'])} {a['mgmt_address']}, gateway {a['mgmt_gateway'] or 'the other host'}",
                f"Cluster link    {nic_label(a['ha_link'])}"]
    elif a["role"] == "web":
        lan = "Management" if manager_cluster(a) else "LAN"
        out += [f"{lan:<16}{nic_label(a['lan'])}",
                f"Address         {a['address'] or 'DHCP'}",
                ]
        if a.get("portal"):
            out.append(f"LAN             {nic_label(a['portal'])} {a.get('portal_address') or 'DHCP'}")
        on_portal = bool(a.get("portal")) and a.get("gateway_on") == "portal"
        gw = a.get("portal_gateway") if on_portal else a["gateway"]
        out.append(f"Default gateway {gw or 'from DHCP'}" + (" (on the LAN)" if on_portal else ""))
    else:
        out += [f"WAN interface   {nic_label(a['wan'])}",
                f"WAN address     {a['wan_address'] or ('DHCP (no default route)' if route_from(a) == 'lan' else 'DHCP')}",
                f"Default gateway {a['gateway'] or ('from DHCP on the LAN' if route_from(a) == 'lan' else 'from DHCP')}",
                f"LAN interface   {nic_label(a['lan'])}",
                f"LAN address     {a['address'] or ('DHCP' if route_from(a) == 'lan' else 'DHCP (no default route)')}",
                f"LAN DHCP server {fmt_range(a.get('dhcp_range')) or ('unchanged' if a.get('reconfigure') and a['address'] else 'off')}"]
        if a["role"] == "agent":
            out.append(f"portitor-manager    {a['web_from']}")
        if a["role"] == "primary" and a.get("mgmt"):
            out += [f"Management      {nic_label(a['mgmt'])} {a['mgmt_address']}, gateway {a['mgmt_gateway'] or 'the other host'}",
                    f"Cluster link    {nic_label(a['ha_link'])}"]
    if a.get("nic_names"):
        by_mac = {n["mac"].lower(): n["name"] for n in nics()}
        out.append("Interface names " + ", ".join(f"{by_mac.get(m, m)} \u2192 {n}" for m, n in a["nic_names"].items()))
    out += [f"DNS servers     {' '.join(a['dns']) or 'from DHCP'}",
            f"Host name       {a['hostname']}",
            f"Time zone       {a['tz']}",
            f"Keyboard        {a['keyboard']}"]
    if a.get("reconfigure"):
        out.append(f"Password        {'new' if a['password'] else 'unchanged'}")
    return out


def gui_text(a: dict) -> str:
    return f"""{"Open the GUI from the LAN:" if a["role"] == "both" else "Open the GUI:"}

    {a['url']}    user {GUI_USER}

The browser warns about the self-signed certificate; its SHA-256 fingerprint is
    {a['cert_fp']}
"""


def join_text(a: dict) -> str:
    """Agent role or HA host: the manager string for portitor-manager, and how to use it."""
    d = decode_portal(portal_string(a))
    ip = gui_ip(a)
    return f"""This firewall's GUI: https://{ip}/ (user {GUI_USER}). To serve it from
portitor-manager on another host too, run portitor setup --join there (installed
from the ISO as "web") and paste this portal string:

{portal_string(a)}

Easiest is to copy it over SSH (ssh {CONSOLE_USER}@{ip}, then sudo
portitor setup --show-join). A portitor-manager installed with install.py takes the
same under firewalls: in {WEB_YAML}:
  - name: {d['name']}
    url: {d['url']}
    fingerprint: {d['fingerprint']}
It names no secret: the users log in to the firewall itself.
"""


def ha_portal_text(a: dict) -> str:
    """An HA host: the portal string, which names the host by its host name: the
    two hosts of a pair need different ones (a portal keeps one entry per name)."""
    return f"""{join_text(a)}
Give the pair's two hosts different host names: portitor-manager keeps one entry per
name, so a second host of the same name replaces the first. Both are added to the
same portitor-manager. Its address must be on the management network, and it is the
witness too (see High availability in the GUI's Help).
"""


def secondary_text(a: dict) -> str:
    """Secondary role: the string for the primary, and how to use it."""
    return f"""This host is ready to be the HA secondary. In the portal, an HA firewall
(Add HA firewall, then its two hosts) does the rest without this string. Or, on the primary, run
portitor setup --join and paste this secondary string (it holds this host's
agent token: keep it to yourself):

{secondary_string(a)}

Easiest is to copy it over SSH (ssh {CONSOLE_USER}@{a['mgmt_address'].ip}, then sudo
portitor setup --show-join). The primary then adds this host and commits the pair;
from then on this host's portitor-config is a read-only copy of the primary's
(log in with the primary's users).

""" + ha_portal_text(a)


def primary_text(a: dict) -> str:
    return f"""This host is the primary of an HA pair. Install the secondary from the ISO
("secondary"). Then add both in the portal (Add HA firewall: nothing to copy), or
paste the string its setup shows into portitor setup --join here. For a
failover by itself, give the pair an external witness (the portal's HA
firewall does): see High availability in the GUI's Help.

{gui_text(a)}
{ha_portal_text(a)}"""


def intro(role: str) -> str:
    """portitor-setup after the first setup: what it changes."""
    if role == "both":
        return ("The first setup has run already. This changes the LAN and WAN interfaces and "
                "addresses, the default gateway, the DNS servers, the time zone and the keyboard "
                "layout, and deploys at once, without the confirm timeout. Other settings are "
                "kept. A session over the old LAN address drops; the console is the safe place "
                "to run this.")
    if role == "agent":
        return ("The first setup has run already. This changes the LAN and WAN interfaces and "
                "addresses, the default gateway, the DNS servers, portitor-manager's address, the time "
                "zone and the keyboard layout, and deploys at once. A new LAN address makes a new "
                "GUI certificate: portitor-manager then needs the new manager string (sudo "
                "portitor setup --show-join).")
    return ("The first setup has run already. This changes this host's interface and address, "
            "the DNS servers, the time zone, the keyboard layout and the password. A session "
            "over the old address drops. portitor setup --join serves another firewall.")


# ---------------------------------------------------------------------------
# text UI
# ---------------------------------------------------------------------------


HELP_FORM = "Tab: next field · F8: next step · Esc: step list"
# In the first-boot kiosk (portitor-setup-kiosk: foot under cage), whose
# keyboard layout is fixed when it starts: a new layout exits with RELAUNCH,
# and the kiosk starts again with it, the setup then past its keyboard step
# (KEYBOARD_SET).
KIOSK = os.environ.get("PORTITOR_KIOSK") == "1"
KEYBOARD_SET = KIOSK and os.environ.get("PORTITOR_KEYBOARD_SET") == "1"
RELAUNCH = 75
# The step list's marks; the Linux console's font has no ✓, the kiosk's
# (DejaVu Sans Mono) no emoji.
LINUX_CONSOLE = os.environ.get("TERM") == "linux"
MARK_DONE = "+" if LINUX_CONSOLE else "✓"
MARK_LOCKED = "x" if LINUX_CONSOLE else "·" if KIOSK else "\U0001f512"
KIOSK_LAUNCHER = "/usr/lib/portitor/setup-kiosk"


def to_kiosk() -> None:
    """On a local text console (tty1-tty63), runs again in the kiosk instead;
    over SSH or a serial line the terminal already has colours and the mouse."""
    if KIOSK or os.environ.get("PORTITOR_TEXT") or os.environ.get("TERM") != "linux":
        return
    if local_console() and os.access(KIOSK_LAUNCHER, os.X_OK):
        os.execv(KIOSK_LAUNCHER, [KIOSK_LAUNCHER, *sys.argv[1:]])


def local_console() -> bool:
    """Whether this runs on a virtual console: sudo gives its command a
    pseudo-terminal of its own (use_pty), so the first terminal of this
    process or a parent that is no pseudo-terminal decides."""
    pid = os.getpid()
    for _ in range(16):
        try:
            tty = os.readlink(f"/proc/{pid}/fd/0")
        except OSError:
            return False
        if not tty.startswith("/dev/pts/"):
            return re.fullmatch(r"/dev/tty[1-9][0-9]?", tty) is not None
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
            pid = int(stat.rpartition(")")[2].split()[1])
        except (OSError, ValueError, IndexError):
            return False
        if pid <= 1:
            return False
    return False

# The interfaces each machine type needs, in the order of the roles' numbers.
NIC_ROLES = {
    "both": [("wan", "WAN"), ("lan", "LAN")],
    "agent": [("wan", "WAN"), ("lan", "LAN")],
    "web": [("lan", "LAN")],
    "web_cluster": [("lan", "Management"), ("portal", "LAN")],
    "primary": [("wan", "WAN"), ("lan", "LAN"), ("mgmt", "Management"), ("ha_link", "Cluster link")],
    "secondary": [("mgmt", "Management"), ("ha_link", "Cluster link")],
}
TAGS = {"Management": "Mgmt", "cluster link": "HA"}  # on the interface's line, which is short
NIC_KEYS = ("wan", "lan", "mgmt", "ha_link", "portal")
OPTIONAL_ROLES = ("portal",)  # a role that may stay without an interface


# Names the NICs get at boot (dev/design-nic-names.md), proposed by role;
# the portal LAN of a manager keeps its kernel name.
NIC_NAME_PROPOSALS = {"wan": "wan", "lan": "lan", "mgmt": "mgmt", "ha_link": "cluster"}
NIC_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$")
# The names the kernel and udev give (as fwconfig.IsKernelStyleName).
KERNEL_STYLE_RE = re.compile(r"^((eth|wlan|usb)[0-9]+|(en|wl|ww|ib|sl)[opsxPvbaiud][0-9a-f].*)$")
RESERVED_PREFIXES = ("ifb-", "n64-", "ovt-", "ha-", "vrrp4-", "vrrp6-", "l3vx-", "l3br-")


def check_nic_name(name: str) -> str:
    """A NIC's name at boot, as fwconfig.CheckNICName; "" keeps the kernel's."""
    if not name:
        return ""
    if not NIC_NAME_RE.match(name):
        raise ValueError("1-15 letters, digits, '.', '_' or '-', starting with a letter or digit")
    if name == "lo":
        raise ValueError("lo is the loopback device")
    if KERNEL_STYLE_RE.match(name):
        raise ValueError(f"{name} looks like a name the kernel gives; choose another (wan, lan, mgmt)")
    if name.startswith(RESERVED_PREFIXES):
        raise ValueError("that prefix is for the firewall's own devices")
    return name


def name_roles(a: dict) -> list[tuple[str, str]]:
    """The roles whose interfaces may be named: a firewall's (the manager's
    one interface is ifupdown's, by its kernel name)."""
    if a.get("role") == "web":
        return []
    roles = NIC_ROLES[choice_of(a["role"], manager_cluster(a))]
    return [(k, t) for k, t in roles if k in NIC_NAME_PROPOSALS]


def nic_roles(a: dict, reconfigure: bool, kept: dict | None = None) -> list[tuple[str, str]]:
    """The roles to give interfaces. Run again, an HA pair's HA link and
    management stay as they are, unless their NIC is gone (kept, the
    state, names none)."""
    roles = NIC_ROLES[choice_of(a["role"], manager_cluster(a))]
    return [(k, t) for k, t in roles
            if not (reconfigure and k in ("mgmt", "ha_link") and (kept is None or kept.get(k)))]


def row(label: str, widget: Widget) -> Horizontal:
    return Horizontal(Label(label, classes="label"), widget, classes="row")


class Page(VerticalScroll):
    """A page of the setup, shown on the right of the step list: Back and
    Next, and an error line."""

    title = ""  # in the step list
    heading = ""
    next_label = "F8-Next"
    primary = ""  # selector of the widget that takes the focus
    first = False
    # The one line under the form; a page with its own keys says them here.
    help = HELP_FORM

    def compose(self) -> ComposeResult:
        self.border_title = self.title
        yield Static(self.heading, classes="heading")
        yield from self.body()
        yield Label(self.help, id="keyhelp")
        yield Label("", id="error")
        with Horizontal(id="buttons"):
            yield from self.buttons()

    def body(self) -> ComposeResult:
        yield from ()

    def buttons(self) -> ComposeResult:
        yield Button("F7-Back", id="back", disabled=self.first)
        yield Button(self.next_label, id="next", variant="primary")

    @property
    def a(self) -> dict:
        return self.app.a

    @property
    def state(self) -> dict:
        return self.app.state

    def value(self, wid: str) -> str:
        return self.query_one(wid, Input).value.strip()

    def field(self, name: str, check: Callable, *args):
        try:
            return check(*args)
        except ValueError as exc:
            raise ValueError(f"{name}: {exc}") from None

    def on_show(self) -> None:
        """The page is shown (again): refresh what the earlier pages decide."""

    def save(self) -> None:
        """Takes the answers into self.a; ValueError says what is wrong."""

    def error(self, msg: str) -> None:
        self.query_one("#error", Label).update(msg)

    def on_descendant_focus(self, event: events.DescendantFocus) -> None:
        """Says how the focused widget is used: a list opens on Enter, not on arrival."""
        w = event.widget
        if isinstance(w, Select):
            text = "Enter: open the list \u00b7 \u2191\u2193 choose \u00b7 Enter: pick \u00b7 Esc: close"
        elif isinstance(w, Button):
            text = "Enter: press the button \u00b7 Tab: next field \u00b7 Esc: step list"
        else:
            text = self.help
        self.query_one("#keyhelp", Label).update(text)

    def focus_primary(self) -> None:
        for w in self.query(self.primary or "Input, Select, OptionList, Button"):
            if w.focusable:
                w.focus()
                return

    @on(Button.Pressed, "#back")
    async def _back(self) -> None:
        await self.screen.go(self.screen.index_of(self) - 1, focus=True)

    @on(Button.Pressed, "#next")
    @on(Input.Submitted)
    async def next(self) -> None:
        await self.screen.go(self.screen.index_of(self) + 1, focus=True)


class KeyboardPage(Page):
    title = "Keyboard"
    heading = "Keyboard layout"
    primary = "#layouts"

    def body(self) -> ComposeResult:
        if self.app.reconfigure:
            yield Static(intro(self.state.get("role") or "both"), classes="text")
        yield Static("It applies at once, so the password is typed with it. Type to search.", classes="text")
        yield Input(placeholder="search, e.g. swedish", id="search")
        yield OptionList(id="layouts")

    def on_mount(self) -> None:
        self.known = xkb_layouts()
        # By name, which mostly starts with the language or country.
        self.ordered = sorted(self.known.items(), key=lambda cn: (cn[1].casefold(), cn[0]))
        self.fill("", self.state.get("keyboard") or current_layout())

    def fill(self, word: str, select: str = "") -> None:
        layouts = self.query_one("#layouts", OptionList)
        layouts.clear_options()
        word = word.lower()
        found = [(c, n) for c, n in self.ordered if word in c or word in n.lower()]
        layouts.add_options([Option(f"{c:<8} {n}", id=c) for c, n in found])
        codes = [c for c, _ in found]
        if codes:
            layouts.highlighted = codes.index(select) if select in codes else 0

    @on(Input.Changed, "#search")
    def _search(self, event: Input.Changed) -> None:
        self.fill(event.value)

    @on(OptionList.OptionSelected)
    async def _chosen(self) -> None:
        await self.next()

    def save(self) -> None:
        layouts = self.query_one("#layouts", OptionList)
        if layouts.highlighted is None:
            raise ValueError("no layout matches the search")
        code = layouts.get_option_at_index(layouts.highlighted).id
        if code != self.a.get("keyboard"):
            set_keyboard(code)
            self.app.refresh(repaint=True)
        if KIOSK and code != os.environ.get("XKB_DEFAULT_LAYOUT"):
            self.app.exit(return_code=RELAUNCH)
            # Stops the step here (the error line says why) while the app exits.
            raise ValueError("Starting the console again with this layout...")
        self.a["keyboard"] = code


class RolePage(Page):
    title = "Machine type"
    heading = "What this machine runs"
    primary = "#roles"

    def body(self) -> ComposeResult:
        options: list[Option] = []
        for group, items in ROLE_GROUPS:
            options.append(Option(group, id=f"group_{len(options)}", disabled=True))
            options += [Option(f"  {label:<21} {text}", id=cid) for cid, _, _, label, text in items]
        yield OptionList(*options, id="roles")

    def on_mount(self) -> None:
        roles = self.query_one("#roles", OptionList)
        cid = choice_of(self.state.get("role") or "both", bool(self.state.get("cluster")))
        ids = [roles.get_option_at_index(i).id for i in range(roles.option_count)]
        roles.highlighted = ids.index(cid if cid in CHOICES else "both")

    @on(OptionList.OptionSelected)
    async def _chosen(self) -> None:
        await self.next()

    def save(self) -> None:
        roles = self.query_one("#roles", OptionList)
        cid = roles.get_option_at_index(roles.highlighted or 0).id
        if cid not in CHOICES:
            raise ValueError("pick a machine type")
        self.a["role"], self.a["cluster"], _, _ = CHOICES[cid]


MODES = [("Static", "static"), ("DHCP", "dhcp")]


class NicPage(Page):
    """Gives interfaces their roles (WAN, LAN, HA link, ...): the interfaces
    in one list, the roles in another, numbered. Up and Down pick an
    interface, a digit gives it that role (replacing its old one, and taking
    the role from another interface); Enter in the roles list does the same."""

    title = "Interfaces"
    heading = "Assign the interfaces"
    primary = "#nics, #next"
    help = ("Click an interface, then its role · Del: clear · F8: next step" if KIOSK else
            "↑↓: pick interface · 1-9: its role · Del: clear · F8: next step")

    def body(self) -> ComposeResult:
        self.roles = nic_roles(self.a, self.app.reconfigure, self.state)
        self.assign: dict[str, str] = {k: v for k, _ in self.roles if (v := self.a.get(k) or self.state.get(k))}
        self.nic_list: list[dict[str, str]] = []
        if not self.roles:
            yield Static("Nothing to assign here: this firewall cluster's management and cluster link interfaces are kept as "
                         "they are.", classes="text")
            return
        yield Static({
            "web": "LAN: the interface this host uses to reach the firewalls, and where users browse portitor-manager.",
            "web_cluster": "Management: the interface this host uses to reach the firewalls. With a firewall cluster it is not for the "
                   "Internet: the primary can be down, so the default gateway belongs on the LAN, the "
                   "gateway that moves with the active firewall. "
                   "LAN, optional: another interface, where users browse portitor-manager.",
            "secondary": "A cluster secondary needs only its cluster link, a direct cable to the primary, and its "
                         "management interface; the primary configures the rest.",
        }.get(choice_of(self.a["role"], manager_cluster(self.a)), "The WAN connects to the Internet, which the firewall needs for updates; the LAN "
                              "is where you reach the GUI from.")
            + " Plug in a cable to see which interface it is (up: link).", classes="text")
        if self.state.get("missing_nics"):
            yield Static("Not found any more: " + ", ".join(self.state["missing_nics"])
                         + ". Give their roles an interface again.", classes="text")
        with Horizontal(id="nic_cols"):
            with Vertical(id="nic_left"):
                yield Label("Interfaces", classes="colhead")
                yield OptionList(id="nics")
            with Vertical(id="nic_right"):
                yield Label("Roles", classes="colhead")
                yield OptionList(id="roles")
        yield Button("Reload interfaces", id="reload")

    def on_mount(self) -> None:
        if self.roles:
            self.query_one("#roles", OptionList).add_options(
                [Option("", id=f"role_{k}") for k, _ in self.roles])
            self.load()

    def role_of(self, nic: str) -> str:
        return next((t for k, t in self.roles if self.assign.get(k) == nic), "")

    def nic_text(self, i: int) -> str:
        """Two lines (the console is 80 columns): name and role; the MAC address and link."""
        n = self.nic_list[i]
        role = self.role_of(n["name"])
        return (f"{n['name']}" + (f"  \u2192 {TAGS.get(role, role)}" if role else "")
                + f"\n{n['mac']} {'up' if n['carrier'] else '--'}")

    def role_text(self, j: int) -> str:
        return f"{j + 1}  {self.roles[j][1]}"

    def show(self) -> None:
        """The prompts again, from the assignments."""
        nics_l, roles_l = self.query_one("#nics", OptionList), self.query_one("#roles", OptionList)
        for i in range(len(self.nic_list)):
            nics_l.replace_option_prompt_at_index(i, self.nic_text(i))
        for j in range(len(self.roles)):
            roles_l.replace_option_prompt_at_index(j, self.role_text(j))

    @on(Button.Pressed, "#reload")
    def load(self) -> None:
        nics_l, roles_l = self.query_one("#nics", OptionList), self.query_one("#roles", OptionList)
        keep = nics_l.highlighted or 0
        self.nic_list = nics()[:26]
        names = {n["name"] for n in self.nic_list}
        self.assign = {k: v for k, v in self.assign.items() if v in names}
        nics_l.clear_options()
        nics_l.add_options([Option(self.nic_text(i), id=f"nic{i}") for i in range(len(self.nic_list))])
        if self.nic_list:
            nics_l.highlighted = min(keep, len(self.nic_list) - 1)
        if roles_l.highlighted is None:
            roles_l.highlighted = 0
        self.show()

    def give(self, j: int) -> None:
        """The highlighted interface gets role j; an interface has one role
        and a role one interface."""
        nics_l, roles_l = self.query_one("#nics", OptionList), self.query_one("#roles", OptionList)
        if nics_l.highlighted is None or not 0 <= j < len(self.roles):
            return
        nic, key = self.nic_list[nics_l.highlighted]["name"], self.roles[j][0]
        roles_l.highlighted = j
        # Replaces the interface's role, and takes the role from another interface.
        self.assign = {k: v for k, v in self.assign.items() if v != nic}
        self.assign[key] = nic
        self.show()

    def clear(self) -> None:
        nics_l = self.query_one("#nics", OptionList)
        if nics_l.highlighted is not None:
            nic = self.nic_list[nics_l.highlighted]["name"]
            self.assign = {k: v for k, v in self.assign.items() if v != nic}
            self.show()

    @on(OptionList.OptionSelected, "#nics")
    def _nic_chosen(self) -> None:
        self.query_one("#roles", OptionList).focus()

    @on(OptionList.OptionSelected, "#roles")
    def _role_chosen(self, event: OptionList.OptionSelected) -> None:
        self.give(event.option_index)
        self.query_one("#nics", OptionList).focus()

    def on_key(self, event: events.Key) -> None:
        if not self.roles:
            return
        ch = event.character or ""
        if len(ch) == 1 and "1" <= ch <= "9":
            self.give(int(ch) - 1)
        elif event.key == "left":
            self.query_one("#nics", OptionList).focus()
        elif event.key == "right":
            self.query_one("#roles", OptionList).focus()
        elif event.key in ("delete", "backspace"):
            self.clear()
        else:
            return
        event.stop()
        event.prevent_default()

    def save(self) -> None:
        a = self.a
        missing = [t for k, t in self.roles if k not in self.assign and k not in OPTIONAL_ROLES]
        if missing:
            raise ValueError("give an interface to: " + ", ".join(missing))
        for k in NIC_KEYS:
            if k in self.assign:
                a[k] = self.assign[k]
            elif not self.app.reconfigure or any(k == r for r, _ in self.roles):
                a[k] = ""
        if a["role"] == "web" and not manager_cluster(a):
            a["portal"] = ""  # a standalone manager has the one interface


class NamePage(Page):
    """Names the interfaces: those the last page assigned get wan, lan, mgmt
    or cluster proposed, every other NIC may get one too (a cluster
    secondary's traffic interfaces: the primary's names). The NICs keep them
    at every boot; empty keeps the kernel's name."""

    title = "Interface names"
    heading = "Name the interfaces"

    def body(self) -> ComposeResult:
        yield Static("Rules, logs and the configuration name an interface by its name. Give each one a name that "
                     "says what it is; empty keeps the name the kernel gave it. In a firewall cluster, give the "
                     "same interfaces the same names on both firewalls (the WAN and LAN of the secondary too).",
                     classes="text")
        self.nic_list = nics()[:26]
        if self.a.get("role") == "web":
            yield Static("portitor-manager's interfaces keep their names.", classes="text")
            return
        for i, n in enumerate(self.nic_list):
            yield Horizontal(Label(n["name"], classes="label", id=f"nl{i}"),
                             Input(id=f"nn{i}", placeholder=n["name"]), classes="row")

    def on_show(self) -> None:
        if self.a.get("role") == "web":
            return
        by_nic = {self.a.get(k): (k, t) for k, t in name_roles(self.a) if self.a.get(k)}
        given = self.a.get("nic_names") or {}
        for i, n in enumerate(self.nic_list):
            k, t = by_nic.get(n["name"], ("", ""))
            self.query_one(f"#nl{i}", Label).update(f"{t or 'Other'} ({n['name']})")
            inp = self.query_one(f"#nn{i}", Input)
            if not inp.value:
                inp.value = given.get(n["mac"].lower()) or NIC_NAME_PROPOSALS.get(k, "")

    def save(self) -> None:
        names: dict[str, str] = {}
        if self.a.get("role") == "web":
            self.a["nic_names"] = names
            return
        kernel = {n["name"] for n in self.nic_list}
        for i, n in enumerate(self.nic_list):
            name = self.field(n["name"], check_nic_name, self.value(f"#nn{i}"))
            if not name or name == n["name"]:
                continue
            if name in names.values():
                raise ValueError(f"{n['name']}: {name} is another interface's name")
            if name in kernel:
                raise ValueError(f"{n['name']}: an interface is named {name} already")
            names[n["mac"].lower()] = name
        self.a["nic_names"] = names


class NetworkPage(Page):
    """The addresses (or DHCP) of the interfaces the last page assigned."""

    title = "Addresses"
    heading = "Addresses"

    def kind(self) -> str:
        """fw: the firewall's LAN and WAN; host: portitor-manager only; dns: an
        HA secondary, whose LAN and WAN the primary configures."""
        return {"web": "host", "secondary": "dns"}.get(self.a["role"], "fw")

    def ha(self) -> bool:
        """The management address is asked here (a firewall cluster's first setup)."""
        return self.a["role"] in HA_ROLES and not self.app.reconfigure

    def portal_nic(self) -> str:
        return self.a["portal"] if "portal" in self.a else self.state.get("portal", "")

    def nic_of(self, key: str) -> str:
        return self.portal_nic() if key == "portal" else self.a.get(key) or self.state.get(key) or ""

    def section_text(self, key: str, title: str) -> str:
        nic = self.nic_of(key)
        return f"{title}: {nic_label(nic)}" if nic else title

    def section(self, key: str, title: str) -> Static:
        return Static(self.section_text(key, title), id=f"sec_{key}", classes="section")

    def on_show(self) -> None:
        """The interfaces may have changed on the last page."""
        for box in self.query("#portal_box"):
            box.display = bool(self.portal_nic())
        for w in self.query(".section").results(Static):
            key = (w.id or "")[4:]
            w.update(self.section_text(key, self.titles[key]))

    def body(self) -> ComposeResult:
        kind, st, role = self.kind(), self.state, self.a["role"]
        static = st.get("address", "") not in ("", "dhcp")
        mgr_cluster = manager_cluster(self.a)
        self.titles = {"wan": "WAN", "lan": "Management" if mgr_cluster else "LAN",
                       "mgmt": "Management", "ha_link": "Cluster link", "portal": "LAN"}
        if kind == "fw":
            yield self.section("wan", "WAN")
            yield row("WAN IPv4", Select(MODES, id="wan_mode", allow_blank=False,
                                         value="static" if st.get("wan_address") else "dhcp"))
            yield row("WAN address", Input(st.get("wan_address", ""), id="wan_address", placeholder="203.0.113.2/24"))
            yield row("Default gateway", Input(st.get("gateway", ""), id="gateway", placeholder="203.0.113.1"))
            yield self.section("lan", "LAN")
            if role != "agent":
                yield row("LAN IPv4", Select(MODES, id="lan_mode", allow_blank=False,
                                             value="dhcp" if st.get("address") == "dhcp" else "static"))
            if role != "agent":
                yield row("Default route", Select([("From the WAN", "wan"), ("From the LAN", "lan")], id="default_route",
                                                  allow_blank=False, value=st.get("default_route") or "wan"))
                yield Static("With DHCP on both, the default route is taken from one of them only.", classes="hint")
            yield row("LAN address", Input(st.get("address") if static else "192.168.1.1/24", id="address",
                                           placeholder="192.168.1.1/24"))
            yield row("LAN DHCP server", Select([("Off", "off"), ("On", "on")], id="dhcp_mode", allow_blank=False,
                                                value="on" if st.get("dhcp_range") else "off"))
            yield row("DHCP range", Input(st.get("dhcp_range", ""), id="dhcp_range",
                                          placeholder="192.168.1.100-192.168.1.199"))
            yield Static("Hands out addresses on the LAN, with the firewall as gateway and the DNS servers "
                         "below." + (" Off leaves a DHCP server set up in the GUI as it is."
                                     if self.app.reconfigure else ""), classes="hint")
        elif kind == "dns":
            yield Static("A cluster secondary takes its LAN, WAN and everything else from the primary once the "
                         "pair is committed; it needs only its management address and the DNS servers it "
                         "uses until then." if self.ha() else
                         "A cluster secondary takes its LAN, WAN and everything else from the primary once the "
                         "pair is committed; here only the DNS servers it uses until then.", classes="text")
        else:
            yield self.section("lan", self.titles["lan"])
            yield row("IPv4", Select(MODES, id="lan_mode", allow_blank=False, value="static" if static else "dhcp"))
            yield row("Address", Input(st.get("address", "") if static else "", id="address", placeholder="192.168.1.10/24"))
            yield row("Default gateway", Input(st.get("gateway", ""), id="gateway", placeholder="192.168.1.1"))
            yield Static("Static: the gateway's address; DHCP: the lease's." + (
                         " With a firewall cluster the default gateway belongs on the LAN (the one that moves "
                         "with the active firewall), not here: the primary can be down." if mgr_cluster else ""),
                         classes="hint")
            # Shown when the last page gave an interface the role.
            pstatic = st.get("portal_address", "") not in ("", "dhcp")
            with Vertical(id="portal_box"):
                yield self.section("portal", "LAN")
                yield row("IPv4", Select(MODES, id="portal_mode", allow_blank=False,
                                         value="static" if pstatic else "dhcp"))
                yield row("Address", Input(st.get("portal_address", "") if pstatic else "", id="portal_address",
                                           placeholder="10.0.0.10/24"))
                yield row("Default gateway", Input(st.get("portal_gateway", ""), id="portal_gateway",
                                                   placeholder="10.0.0.1"))
                yield row("Gateway on", Select([("Management", "lan"), ("LAN", "portal")], id="gateway_on",
                                               allow_blank=False,
                                               value="portal" if st.get("gateway_on") == "portal" else "lan"))
                yield Static("Where users browse portitor-manager, which proxies to the firewalls. The host has one "
                             "default gateway: on the Management interface or on this one, as set under "
                             "Gateway on.", classes="hint")
        if self.ha():
            yield self.section("mgmt", "Management")
            yield row("Address", Input(st.get("mgmt_address", ""), id="mgmt_address", placeholder="172.25.38.1/24"))
            yield row("Gateway", Input(st.get("mgmt_gateway", ""), id="mgmt_gateway", placeholder="optional, e.g. 172.25.38.254"))
            yield Static("What the host itself uses while it is the standby: updates, NTP, the witness. "
                         "Optional: left empty, the other host of the cluster is the gateway (the active one "
                         "forwards for the standby). A static address; the network must not be the cluster's.",
                         classes="hint")
            yield self.section("ha_link", "Cluster link")
            yield Static("No address: the hosts use the IPv6 link-local addresses fe80::1 (primary) and "
                         "fe80::2 (secondary) on it.", classes="hint")
        yield Static("DNS", classes="subhead")
        yield row("DNS servers", Input(st.get("dns") or (PUBLIC_DNS if kind == "dns" else ""), id="dns",
                                       placeholder="" if kind == "dns" else "empty: from DHCP"))
        if kind == "dns":
            hint = "DNS servers the firewall itself uses until the cluster is committed: one to three addresses."
        elif kind == "host":
            hint = ("DNS servers this host uses, for updates. Leave empty to use the ones the DHCP server "
                    "of an interface on DHCP offers now (" + PUBLIC_DNS + " if none answers); they are not "
                    "followed afterwards. Required when both interfaces are static.")
        else:
            hint = ("DNS servers the firewall itself uses, for updates and IP lists. Leave empty to use the "
                    "ones the DHCP server on the DHCP interface offers (the WAN's, else the LAN's); the "
                    "firewall then follows them as the lease changes (" + PUBLIC_DNS + " until it has them).")
        yield Static(hint, classes="hint")
        if role == "agent":
            yield row("portitor-manager from", Input(st.get("web_from", ""), id="web_from", placeholder="the LAN network"))
            yield Static("portitor-manager, which serves this firewall's GUI too, calls it from this address or "
                         "network; the firewall believes the browser's address it passes on (for the login "
                         "limits). The GUI is open from the LAN.", classes="hint")

    def on_mount(self) -> None:
        self.modes()

    @on(Select.Changed)
    def modes(self) -> None:
        for sid, ids in (("#lan_mode", ["#address"] + (["#gateway"] if self.kind() == "host" else [])),
                         ("#portal_mode", ["#portal_address", "#portal_gateway"]),
                         ("#wan_mode", ["#wan_address", "#gateway"])):
            for mode in self.query(sid).results(Select):
                for i in ids:
                    self.query_one(i).disabled = mode.value == "dhcp"
        # Only the interface that carries the default gateway takes one.
        for on in self.query("#gateway_on").results(Select):
            for gid, mine in (("#gateway", "lan"), ("#portal_gateway", "portal")):
                for g in self.query(gid).results(Input):
                    if on.value != mine:
                        g.disabled = True
        # Only one DHCP interface takes the default route.
        for route in self.query("#default_route").results(Select):
            route.disabled = self.static("#lan_mode") or self.static("#wan_mode")
        # A DHCP server needs the static LAN.
        for dhcp in self.query("#dhcp_mode").results(Select):
            dhcp.disabled = not self.static("#lan_mode")
            rng = self.query_one("#dhcp_range", Input)
            rng.disabled = dhcp.disabled or dhcp.value == "off"
            if not rng.disabled and not rng.value.strip():
                self.fill_range()

    @on(Input.Changed, "#address")
    def fill_range(self) -> None:
        """A range in the LAN, while the one there is not (or empty)."""
        for rng in self.query("#dhcp_range").results(Input):
            try:
                addr = check_address(self.value("#address"))
            except ValueError:
                return
            try:
                check_dhcp_range(rng.value.strip(), addr)
            except ValueError:
                rng.value = default_dhcp_range(addr)

    def static(self, wid: str) -> bool:
        modes = self.query(wid).results(Select)
        return all(m.value == "static" for m in modes)

    def save(self) -> None:
        a, kind = self.a, self.kind()
        a["dhcp_range"] = None
        a["mgmt_address"] = a["mgmt_gateway"] = a["portal_address"] = None
        if kind == "dns":
            a["wan"], a["wan_address"], a["default_route"], a["web_from"] = "", None, "wan", ""
            if self.app.reconfigure:
                a.update({k: v for k, v in answers_of(self.state).items() if k != "dns"})
            else:
                a["mgmt_address"] = self.field("Management address", check_address, self.value("#mgmt_address"))
                a["mgmt_gateway"] = self.field("Gateway", check_mgmt_gateway, self.value("#mgmt_gateway"), a["mgmt_address"])
                # The secondary is reached on its management address.
                a["lan"], a["address"], a["gateway"] = a["mgmt"], a["mgmt_address"], a["mgmt_gateway"]
            a["dns"] = self.field("DNS servers", parse_dns, self.value("#dns"))
            return
        if kind == "host":
            a["address"] = self.field("Address", check_address, self.value("#address")) if self.static("#lan_mode") else None
            a["gateway"] = self.field("Default gateway", check_mgmt_gateway, self.value("#gateway"), a["address"]) if a["address"] else None
            a["wan"], a["wan_address"] = "", None
            a["portal_address"] = a["portal_gateway"] = None
            a["gateway_on"] = "lan"
            if a.get("portal"):
                a["portal_address"] = (self.field("LAN address", check_address, self.value("#portal_address"),
                                                  a["address"]) if self.static("#portal_mode") else None)
                if self.query_one("#gateway_on", Select).value == "portal":
                    a["gateway_on"], a["gateway"] = "portal", None
                    if a["portal_address"]:
                        a["portal_gateway"] = self.field("Default gateway", check_mgmt_gateway,
                                                         self.value("#portal_gateway"), a["portal_address"])
        else:
            a["address"] = self.field("LAN address", check_address, self.value("#address")) if self.static("#lan_mode") else None
            on = a["address"] and self.query_one("#dhcp_mode", Select).value == "on"
            a["dhcp_range"] = self.field("DHCP range", check_dhcp_range, self.value("#dhcp_range"), a["address"]) if on else None
            a["wan_address"] = (self.field("WAN address", check_address, self.value("#wan_address"), a["address"])
                                if self.static("#wan_mode") else None)
            # DHCP brings the default gateway.
            a["gateway"] = (self.field("Default gateway", check_gateway, self.value("#gateway"), a["wan_address"])
                            if a["wan_address"] else None)
            routes = list(self.query("#default_route").results(Select))
            a["default_route"] = str(routes[0].value) if routes and not routes[0].disabled else "wan"
            if self.ha():
                a["mgmt_address"] = self.field("Management address", check_address, self.value("#mgmt_address"))
                a["mgmt_gateway"] = self.field("Gateway", check_mgmt_gateway, self.value("#mgmt_gateway"), a["mgmt_address"])
                for other in (a["address"], a["wan_address"]):
                    if other and a["mgmt_address"].network.overlaps(other.network):
                        raise ValueError("the management network must differ from the LAN's and WAN's")
        a["dns"] = self.field("DNS servers", parse_dns, self.value("#dns"), bool(dhcp_dns_nic(a)))
        a["web_from"] = ""
        if a["role"] == "agent":
            a["web_from"] = self.field("portitor-manager from", check_web_from,
                                       self.value("#web_from") or str(a["address"].network))


class AccountPage(Page):
    title = "Account"
    heading = "Password, host name and time zone"
    primary = "#password"

    def body(self) -> ComposeResult:
        who = (f"the console login {CONSOLE_USER}" if self.a["role"] == "agent"
               else f"the GUI user {GUI_USER} and the console login {CONSOLE_USER}")
        if self.app.reconfigure:
            yield Static(f"A new password for {who}? Leave it empty to keep it.", classes="text")
        else:
            yield Static(f"One password for {who}, {MIN_PASSWORD} characters or more.", classes="text")
        yield row("Password", Input(password=True, id="password"))
        yield row("Again", Input(password=True, id="again"))
        yield row("Host name", Input(self.state.get("hostname") or current_hostname(), id="hostname"))
        yield Static("A name (portitor), or with its domain (fw1.example.com).", classes="hint")
        tz = self.state.get("tz") or current_timezone()
        self.zones = timezones()
        if tz not in self.zones:
            self.zones.append(tz)
        regions = sorted({tz_region(z) for z in self.zones})
        yield row("Region", Select([(r, r) for r in regions], id="region", allow_blank=False, value=tz_region(tz)))
        yield row("Time zone", Select(self.zone_options(tz_region(tz)), id="tz", allow_blank=False, value=tz))
        yield Static("Scheduled tasks use the time zone.", classes="hint")

    def zone_options(self, region: str) -> list[tuple[str, str]]:
        """The region's zones, named without the region (Stockholm)."""
        return [(z.split("/", 1)[1] if "/" in z else z, z) for z in sorted(self.zones) if tz_region(z) == region]

    @on(Select.Changed, "#region")
    def _region(self, event: Select.Changed) -> None:
        select = self.query_one("#tz", Select)
        current = select.value
        options = self.zone_options(str(event.value))
        select.set_options(options)
        if any(v == current for _, v in options):
            select.value = current

    def save(self) -> None:
        a = self.a
        pw = self.query_one("#password", Input).value
        if pw or not self.app.reconfigure:
            if len(pw) < MIN_PASSWORD:
                raise ValueError(f"Password: at least {MIN_PASSWORD} characters")
            if self.query_one("#again", Input).value != pw:
                raise ValueError("Password: the passwords differ")
        a["password"] = pw
        a["hostname"] = self.field("Host name", check_hostname, self.value("#hostname"))
        a["tz"] = check_timezone(str(self.query_one("#tz", Select).value))
        if self.app.reconfigure:
            a["reconfigure"] = True
            # The certificate names the LAN address and the host name.
            a["new_cert"] = (str(a["address"] or "dhcp") != self.state.get("address")
                             or str(a.get("portal_address") or "") != self.state.get("portal_address", "")
                             or a["hostname"] != (self.state.get("hostname") or current_hostname()))


class SummaryPage(Page):
    title = "Apply"
    heading = "Apply these settings?"
    primary = "#next"
    next_label = "Apply"

    def body(self) -> ComposeResult:
        yield Static("\n".join(summary(self.a)), id="summary")

    def buttons(self) -> ComposeResult:
        yield Button("Change", id="back")
        if self.a["wan"] and not (self.a["role"] == "agent" and self.a.get("reconfigure")):
            yield Button("Swap LAN and WAN", id="swap")
        yield Button(self.next_label, id="next", variant="primary")

    @on(Button.Pressed, "#swap")
    def swap(self) -> None:
        # The addresses stay with the LAN and the WAN.
        self.a["lan"], self.a["wan"] = self.a["wan"], self.a["lan"]
        self.query_one("#summary", Static).update("\n".join(summary(self.a)))


class Steps(OptionList):
    """The step list: up and down switch step at once."""

    BINDINGS = [Binding("down", "move(1)", "Next step", show=False), Binding("up", "move(-1)", "Previous step", show=False)]

    async def action_move(self, delta: int) -> None:
        wizard = self.screen
        if 0 <= wizard.at + delta <= wizard.reached:
            await wizard.go(wizard.at + delta)


class Wizard(Screen):
    """The steps on the left, the form of the selected step on the right.

    Up and down in the list switch step (Enter, a click or Tab move into the form;
    Escape back to the list). Going on to a later step takes the answers of
    the current one first; going back does not. A first setup opens a step
    after the one before it was answered; run again, every step is open."""

    # Priority: they work in an input and a list too.
    BINDINGS = [
        Binding("f7", "back", "Back", key_display="F7", priority=True),
        Binding("f8", "next", "Next", key_display="F8", priority=True),
        Binding("f10", "apply", "Apply", key_display="F10", priority=True),
        Binding("escape", "steps", "Steps"),
    ]

    def __init__(self, kinds: list[type[Page]], reconfigure: bool) -> None:
        super().__init__()
        self.reconfigure = reconfigure
        self.kinds = kinds
        self.forms: list[Page | None] = [None] * len(kinds)
        self.done: set[int] = set()  # the steps whose answers are taken
        self.at = 0
        self.reached = len(kinds) - 1 if reconfigure else 0
        self.marked = self.reached if reconfigure else -1

    def compose(self) -> ComposeResult:
        yield Header(icon=" ")
        with Horizontal(id="wizard"):
            yield Steps(*[Option(self.step_label(i), id=f"step{i}") for i in range(len(self.kinds))], id="steps")
            yield Vertical(id="pages")
        yield StatusBar()

    def step_label(self, i: int) -> str:
        """A step in the list: done (its answers taken), locked (not reached) or open."""
        mark = MARK_DONE if i in self.done else MARK_LOCKED if i > self.reached else " "
        return f"{mark}{' ' * (3 - cell_len(mark))}{i + 1}. {self.kinds[i].title}"

    def label_steps(self) -> None:
        steps = self.query_one("#steps", OptionList)
        for i in range(len(self.kinds)):
            steps.replace_option_prompt_at_index(i, self.step_label(i))

    async def on_mount(self) -> None:
        self.query_one("#steps").border_title = "Steps"
        # Run again, the forms are all there at once, so Apply takes them all.
        for i in range(len(self.kinds) - 1 if self.reconfigure else 0):
            await self.ensure(i)
        if KEYBOARD_SET and not self.reconfigure:
            # The kiosk started again with the layout chosen: on from there.
            await self.ensure(0)
            self.app.a["keyboard"] = current_layout()
            self.done.add(0)
            self.reached = 1
            await self.show(1, focus=True)
            return
        await self.show(0, focus=not self.reconfigure)
        if self.reconfigure:
            self.action_steps()

    def index_of(self, page: Page) -> int:
        return self.forms.index(page)

    async def ensure(self, i: int) -> Page:
        page = self.forms[i]
        if page is None:
            page = self.forms[i] = self.kinds[i]()
            page.first = i == 0
            page.display = False
            await self.query_one("#pages").mount(page)
        return page

    def mark(self) -> None:
        """Opens the steps up to the one reached."""
        if self.marked == self.reached:
            return
        self.marked = self.reached
        steps = self.query_one("#steps", OptionList)
        for i in range(len(self.kinds)):
            if i > self.reached:
                steps.disable_option_at_index(i)
            else:
                steps.enable_option_at_index(i)

    async def show(self, i: int, focus: bool = False) -> None:
        if i == len(self.kinds) - 1 and self.forms[i]:
            # The summary is made again from the answers.
            await self.forms[i].remove()
            self.forms[i] = None
        page = await self.ensure(i)
        for j, p in enumerate(self.forms):
            if p:
                p.display = j == i
        self.at = i
        self.mark()
        self.label_steps()
        self.query_one("#steps", OptionList).highlighted = i
        page.on_show()
        if focus:
            page.focus_primary()

    async def save_page(self, i: int) -> bool:
        """Takes the answers of step i; on an error, shows it on that step."""
        page = await self.ensure(i)
        a = self.app.a
        role = a.get("role")
        try:
            page.save()
        except ValueError as exc:
            await self.show(i)
            page.error(str(exc))
            return False
        page.error("")
        self.done.add(i)
        if a.get("role") != role:
            # The later forms were made for another role.
            for j in range(i + 1, len(self.kinds)):
                if self.forms[j]:
                    await self.forms[j].remove()
                    self.forms[j] = None
            self.done = {j for j in self.done if j <= i}
            self.reached = min(self.reached, i + 1)
            self.mark()
            self.label_steps()
        return True

    async def go(self, i: int, focus: bool = False) -> bool:
        """Shows step i (past the last: applies); False if the answers of a step before it are wrong."""
        last = len(self.kinds) - 1
        if i < 0 or i == self.at:
            return i == self.at
        if i > last:
            self.app.apply()
            return True
        if i == last:
            for j in range(last):
                if not await self.save_page(j):
                    return False
        elif i > self.at and not await self.save_page(self.at):
            return False
        self.reached = max(self.reached, i)
        await self.show(i, focus)
        return True

    @on(OptionList.OptionSelected, "#steps")
    async def _selected(self, event: OptionList.OptionSelected) -> None:
        """Enter, or a click: the step's form takes the focus."""
        i = event.option_index
        if i == self.at or i <= self.reached:
            await self.go(i, focus=True)

    def action_steps(self) -> None:
        self.query_one("#steps", OptionList).focus()

    async def action_next(self) -> None:
        if self.at < len(self.kinds) - 1:
            await self.go(self.at + 1, focus=True)

    async def action_back(self) -> None:
        if self.at > 0:
            await self.go(self.at - 1, focus=True)

    async def action_apply(self) -> None:
        """F10: takes every step's answers and shows the summary; on the summary, applies."""
        last = len(self.kinds) - 1
        await self.go(last + 1 if self.at == last else last, focus=True)


class LogPage(Screen):
    """A page with the output of what runs."""

    BINDINGS = [Binding("ctrl+q", "app.quit", "Quit")]

    def log_to_me(self) -> None:
        global output
        log = self.query_one(RichLog)
        app = self.app

        def write(msg: str) -> None:
            try:
                app.call_from_thread(log.write, msg)
            except RuntimeError:  # on the app's own thread
                log.write(msg)
        output = write


class ProgressPage(LogPage):
    """Runs the steps; a failed one can be retried."""

    def compose(self) -> ComposeResult:
        yield Header(icon=" ")
        yield Static("Applying the settings", classes="heading")
        yield RichLog(wrap=True, id="log")
        with Horizontal(id="buttons"):
            yield Button("Retry", id="retry", variant="primary", disabled=True)
            yield Button("Give up", id="giveup", variant="error", disabled=True)
        yield StatusBar()

    def on_mount(self) -> None:
        self.log_to_me()
        self.steps = reconfigure_steps(self.app.a["role"]) if self.app.reconfigure else FIRST_STEPS[self.app.a["role"]]
        self.run_from(0)

    @work(thread=True, exclusive=True)
    def run_from(self, i: int) -> None:
        a = self.app.a
        for j in range(i, len(self.steps)):
            if not run_step(a, *self.steps[j]):
                self.app.call_from_thread(self.failed, j)
                return
        finish(a)
        self.app.call_from_thread(self.app.steps_done)

    def failed(self, j: int) -> None:
        self.failed_at = j
        for b in self.query(Button):
            b.disabled = False
        self.query_one("#retry").focus()

    @on(Button.Pressed, "#retry")
    def retry(self) -> None:
        for b in self.query(Button):
            b.disabled = True
        self.run_from(self.failed_at)

    @on(Button.Pressed, "#giveup")
    def give_up(self) -> None:
        self.app.exit(return_code=1, message="Nothing more was changed. Run portitor setup again to retry."
                      if self.app.reconfigure else "The setup runs again at the next boot, or: portitor setup")


class JoinPage(LogPage):
    """portitor-manager only: the portal string from a firewall, served; an HA
    primary: the secondary string, added."""

    def __init__(self, optional: bool) -> None:
        super().__init__()
        self.optional = optional

    @property
    def secondary(self) -> bool:
        return self.app.a.get("role") == "primary"

    def compose(self) -> ComposeResult:
        yield Header(icon=" ")
        if self.secondary:
            yield Static("Add the cluster secondary", classes="heading")
            yield Static("Paste the secondary string that the secondary's setup showed (portitor setup "
                         "--show-join on it shows it again). This adds it and commits the cluster."
                         + (" Later is fine too: portitor setup --join." if self.optional else ""), classes="text")
            yield Input(placeholder=SECONDARY_PREFIX + "...", id="join", password=True)
        else:
            yield Static("Serve a firewall's GUI", classes="heading")
            yield Static("Paste the manager string that the firewall's setup showed (portitor setup "
                         "--show-join on the firewall shows it again)."
                         + (" Later is fine too: portitor setup --join." if self.optional else ""), classes="text")
            yield Input(placeholder=PORTAL_PREFIX + "...", id="join")
        yield Label("", id="error")
        yield RichLog(wrap=True, id="log")
        with Horizontal(id="buttons"):
            if self.optional:
                yield Button("Later", id="later")
            yield Button("Add", id="deploy", variant="primary")
        yield StatusBar()

    def on_mount(self) -> None:
        self.log_to_me()
        self.query_one("#join").focus()

    @on(Button.Pressed, "#later")
    def later(self) -> None:
        self.app.push_screen(DonePage())

    @on(Button.Pressed, "#deploy")
    @on(Input.Submitted)
    def deploy(self) -> None:
        text = "".join(self.query_one("#join", Input).value.split())
        try:
            if self.secondary:
                d = decode_secondary(text)
                shown = f"secondary {d['name']}, management {d['mgmt']}"
            else:
                d = decode_portal(text)
                shown = f"firewall {d['name']}, portitor-config {d['url']}"
        except ValueError as exc:
            self.query_one("#error", Label).update(str(exc))
            return
        self.query_one("#error", Label).update(shown)
        for b in self.query(Button):
            b.disabled = True
        self.run_join(text)

    @work(thread=True, exclusive=True)
    def run_join(self, text: str) -> None:
        ok = join_secondary(self.app.a, text) if self.secondary else join(self.app.a, text)
        self.app.call_from_thread(self.joined, ok)

    def joined(self, ok: bool) -> None:
        if ok:
            self.app.joined = True
            self.app.push_screen(DonePage())
            return
        self.query_one("#error", Label).update("That failed (see below). Try another string"
                                               + (", or Later." if self.optional else "."))
        for b in self.query(Button):
            b.disabled = False


class DonePage(Screen):
    BINDINGS = [Binding("ctrl+q", "app.quit", "Quit")]

    def compose(self) -> ComposeResult:
        a = self.app.a
        yield Header(icon=" ")
        yield Static("Done", classes="heading")
        with VerticalScroll(id="body"):
            if a.get("role") == "agent":
                yield Static(join_text(a), classes="text")
            elif a.get("role") == "secondary" and self.app.mode == "first":
                yield Static(secondary_text(a), classes="text")
            elif a.get("role") == "primary" and self.app.mode == "join":
                yield Static("The firewall cluster is committed: portitor show cluster on either firewall shows it.", classes="text")
            elif a.get("role") == "primary" and self.app.mode == "first" and not self.app.joined:
                yield Static(primary_text(a), classes="text")
            elif self.app.mode == "join":
                yield Static("portitor-manager serves the firewall's GUI now.", classes="text")
            else:
                if self.app.joined and a.get("role") == "primary":
                    yield Static("The firewall cluster is committed: portitor show cluster on either firewall shows it.", classes="text")
                elif self.app.joined:
                    yield Static("portitor-manager serves the firewall's GUI now; log in with the firewall's users.", classes="text")
                yield Static(gui_text(a), classes="text")
        with Horizontal(id="buttons"):
            yield Button("Continue to the login prompt" if self.app.mode == "first" else "Exit",
                         id="exit", variant="primary")
        yield StatusBar()

    def on_mount(self) -> None:
        self.query_one("#exit").focus()

    @on(Button.Pressed, "#exit")
    def done(self) -> None:
        self.app.exit(return_code=0)


# The Linux console's font has none of the block characters of Textual's
# borders: plain lines there.
CONSOLE_CSS = """
Input, OptionList, SelectCurrent, Button, #log { border: solid $panel-lighten-2; }
Input:focus, OptionList:focus, Select:focus > SelectCurrent, Button:focus { border: solid $accent; }
SelectOverlay { border: solid $accent; }
#steps, Page { border: solid $panel-lighten-2; }
#steps:focus, Page:focus-within { border: solid $accent; }
Button { height: 3; }
Button:focus { text-style: bold; }
"""


# build.sh writes the release's version here in the ISO's copy.
SETUP_VERSION = "dev"


class StatusBar(Horizontal):
    """The key hints, with the version at the bottom right."""

    def compose(self) -> ComposeResult:
        yield Footer()
        yield Static(SETUP_VERSION, id="version")


class SetupApp(App):
    TITLE = "Portitor setup"
    # Ctrl-Q does not reach the app in every terminal (xterm.js); priority
    # so an Input's copy binding does not take it.
    BINDINGS = [Binding("ctrl+c", "quit", "Quit", priority=True)]
    ENABLE_COMMAND_PALETTE = False

    def _handle_exception(self, error: Exception) -> None:
        # The traceback Textual prints on exit is lost with tty1's screen.
        logfile("CRASHED:\n" + "".join(traceback.format_exception(error)))
        super()._handle_exception(error)

    CSS = """
    #body { padding: 0 2; }
    StatusBar { dock: bottom; height: 1; }
    StatusBar Footer { dock: none; width: 1fr; }
    StatusBar #version { width: auto; padding: 0 1; color: $text-muted; background: $panel; }
    #wizard { height: 1fr; }
    Header { background: $primary; color: $text; text-style: bold; }
    #steps { width: 28; height: 100%; margin: 1 0 0 1; padding: 0 1; }
    #steps > .option-list--option { padding: 0 1; }
    #steps, Page { border: round $panel-lighten-2; border-title-color: $text-muted; }
    #steps:focus, Page:focus-within { border: round $accent; border-title-color: $accent; border-title-style: bold; }
    .section, .subhead { text-style: bold; color: $accent; padding: 1 0 0 0; }
    .colhead { text-style: bold; color: $text-muted; }
    #nic_cols, #portal_box { height: auto; }
    #nic_left { width: 1fr; height: auto; }
    #nic_right { width: 18; height: auto; margin-left: 1; }
    #nics, #roles { height: auto; max-height: 14; }
    #pages { width: 1fr; height: 100%; }
    Page { height: 100%; padding: 0 2; margin: 1 1 0 1; }
    Page > .heading { padding: 1 0; }
    .heading { text-style: bold; padding: 1 2; }
    #body > .heading { padding: 1 0; }
    .text { padding: 0 0 1 0; }
    .hint { color: $text-muted; padding: 0 0 1 22; }
    .row { height: auto; }
    .label { width: 20; padding: 1 1 0 0; }
    .row Input, .row Select { width: 1fr; }
    #keyhelp { color: $text-muted; padding: 1 0 0 0; height: auto; width: 100%; }
    #error { color: $error; padding: 0; }
    #buttons { height: auto; padding: 1 0; }
    #buttons Button { margin-right: 2; }
    #layouts { height: 1fr; min-height: 10; }
    #log { height: 1fr; border: round $primary; margin: 0 2; }
    #join { margin: 0 2; }
    LogPage #error, LogPage .text { padding: 0 2; }
    """ + (CONSOLE_CSS if os.environ.get("TERM") == "linux" else "")

    def __init__(self, mode: str, state: dict) -> None:
        """mode: first (the first setup), reconfigure (run again) or join (--join)."""
        super().__init__()
        self.mode, self.state = mode, state
        self.reconfigure = mode == "reconfigure"
        self.joined = False
        self.a: dict = {"join": ""}
        if self.reconfigure:
            self.a["role"] = state.get("role") or "both"
            self.a["cluster"] = bool(state.get("cluster"))
            self.pages = [KeyboardPage, NicPage, NetworkPage, AccountPage, SummaryPage]
        else:
            self.pages = [KeyboardPage, RolePage, NicPage, NamePage, NetworkPage, AccountPage, SummaryPage]

    def on_mount(self) -> None:
        if self.mode == "join":
            self.a["role"] = "primary" if self.state.get("role") == "primary" else "web"
            self.push_screen(JoinPage(optional=False))
        else:
            self.push_screen(Wizard(self.pages, self.reconfigure))

    def apply(self) -> None:
        self.push_screen(ProgressPage())

    def steps_done(self) -> None:
        if self.mode == "first" and self.a["role"] in ("web", "primary"):
            self.push_screen(JoinPage(optional=True))
        else:
            self.push_screen(DonePage())


def run_tui(mode: str, state: dict) -> int:
    global output
    to_kiosk()
    # Until a page shows the output; the commands log theirs anyway.
    output = logfile
    app = SetupApp(mode, state)
    app.run()
    return app.return_code if app.return_code is not None else 1


def unattended() -> int:
    say("Portitor first-boot setup (unattended, from firstboot.answers)")
    a = read_answers()
    steps = FIRST_STEPS[a["role"]]
    if not all(run_step(a, *s) for s in steps):
        say("The setup runs again at the next boot, or: portitor setup")
        return 1
    finish(a)
    if a["role"] == "agent":
        say(join_text(a))
    elif a["role"] == "secondary":
        say(secondary_text(a))
    elif a["role"] == "web" and a["join"] and not join(a, a["join"]):
        return 1
    elif a["role"] == "primary" and a["join"] and not join_secondary(a, a["join"]):
        return 1
    say(f"Done. GUI: {a['url']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Portitor setup (see the top of this file).")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--join", nargs="?", const="", default=None, metavar="STRING",
                       help="portitor-manager only: serve the firewall of a manager string; an cluster primary: add the "
                            "secondary of a secondary string (asked for without one)")
    group.add_argument("--convert-manager", action="store_true",
                       help="a manager-only machine from before: run the agent and its own GUI too (its own firewall)")
    group.add_argument("--show-join", action="store_true",
                       help="agent role or an HA host: print the manager string for portitor-manager; a cluster secondary: also the string for the primary")
    args = parser.parse_args()
    if os.geteuid() != 0:
        if shutil.which("sudo"):
            os.execvp("sudo", ["sudo", sys.executable, os.path.abspath(sys.argv[0]), *sys.argv[1:]])
        say("run as root")
        return 1
    state = load_state()
    if args.convert_manager:
        return convert_manager(state)
    if args.join is not None or args.show_join:
        want = ("web", "primary") if args.join is not None else ("agent", "primary", "secondary")
        role = state.get("role") or "both"
        if not DONE.exists() or role not in want:
            say(f"{'--join' if args.join is not None else '--show-join'} is for a machine set up as "
                + " or ".join(f"\"{w}\"" for w in want))
            return 1
        if args.join:
            if role == "primary":
                return 0 if join_secondary({"role": "primary"}, args.join) else 1
            return 0 if join({"role": "web"}, args.join) else 1
        if args.show_join:
            # Plain text, to copy over SSH.
            a = {**answers_of(state), "role": role, "hostname": state.get("hostname") or current_hostname()}
            say(secondary_text(a) if role == "secondary" else
                ha_portal_text(a) if role == "primary" else join_text(a))
            return 0
        return run_tui("join", state)
    if DONE.exists():
        # The agent owns the links now: an interface it keeps down shows no link.
        return run_tui("reconfigure", state)
    if ANSWERS.exists():
        return unattended()
    links_up()
    return run_tui("first", {})


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
