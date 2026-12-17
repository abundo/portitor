# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests of install.py's logic that needs no host: versions, the upgrade
path, release selection, --list --json, the plan's order, argument checks
and the self-update's choices. Run by `make test-install` (stdlib alone)."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import install  # noqa: E402


def rel(tag: str, pre: bool = False, broken: str = "", archs: tuple[str, ...] = ("amd64",)) -> install.Release:
    return install.Release(
        tag=tag, published_at="2026-12-01T10:00:00Z", prerelease=pre, broken=broken,
        assets=[install.Asset(f"portitor_{tag[1:]}_linux_{a}.tar.gz", 1, "u", "a") for a in archs],
    )


def host(name: str, local: bool = False) -> install.Host:
    with mock.patch.object(install, "is_local_address", return_value=local):
        return install.Host(name, "portitor", dry_run=False)


class Versions(unittest.TestCase):
    def test_strip_and_stamp(self) -> None:
        self.assertEqual(install.strip_v(" v1.2.3 "), "1.2.3")
        self.assertEqual(install.strip_v("V1.2.3"), "1.2.3")
        self.assertTrue(install.same_stamp("v1.2.3", "1.2.3"))
        self.assertFalse(install.same_stamp("", ""))
        self.assertFalse(install.same_stamp("v1.2.3", "1.2.4"))

    def test_parse_version(self) -> None:
        self.assertEqual(install.parse_version("v1.2.3"), (1, 2, 3))
        self.assertEqual(install.parse_version("1.10.0-rc1"), (1, 10, 0))
        self.assertIsNone(install.parse_version("dev"))
        self.assertIsNone(install.parse_version("not installed"))

    def test_dev_build(self) -> None:
        self.assertFalse(install.is_dev_build("1.2.3"))
        self.assertTrue(install.is_dev_build("v1.2.3-4-gabcdef"))
        self.assertTrue(install.is_dev_build("v1.2.3-dirty"))
        self.assertTrue(install.is_dev_build("dev"))

    def test_newer_equal_base(self) -> None:
        self.assertTrue(install.version_newer("v1.10.0", "1.9.9"))
        self.assertFalse(install.version_newer("v1.2.0", "1.2.0"))
        self.assertTrue(install.version_newer("v1.0.0", "not installed"))
        self.assertFalse(install.version_newer("latest", "1.0.0"))
        self.assertTrue(install.versions_equal("v1.2.0", "1.2.0"))
        self.assertFalse(install.versions_equal("v1.2.0", "v1.2.0-3-gabc"))
        self.assertTrue(install.same_base("v1.2.0", "v1.2.0-3-gabc"))

    def test_output_and_formats(self) -> None:
        self.assertEqual(install.version_of_output("portitor-manager version 1.2.0\n"), "1.2.0")
        self.assertIsNone(install.version_of_output("garbage"))
        self.assertEqual(install.format_date("2026-12-01T10:00:00Z"), "2026-12-01")
        self.assertEqual(install.format_date(""), "-")
        self.assertEqual(install.goarch("x86_64\n"), "amd64")
        self.assertEqual(install.goarch("aarch64"), "arm64")
        self.assertEqual(install.goarch("riscv64"), "riscv64")


class UpgradePath(unittest.TestCase):
    def test_refuses_before_minimum(self) -> None:
        with self.assertRaisesRegex(install.InstallError, "install 1.0.0 first"):
            install.check_upgrade_path("v1.2.0", {"agent": "0.9.5"})

    def test_allows(self) -> None:
        install.check_upgrade_path("v1.2.0", {"agent": "1.0.0", "web": "not installed"})
        install.check_upgrade_path("v1.0.0", {"agent": "0.9.5"})  # 1.0.0 itself converts
        install.check_upgrade_path("dev", {"agent": "0.9.5"})

    def test_release_minimum(self) -> None:
        with self.assertRaisesRegex(install.InstallError, "install 1.1.0 first"):
            install.check_upgrade_path("v1.3.0", {"agent": "1.0.4"}, (1, 1, 0))
        install.check_upgrade_path("v1.3.0", {"agent": "1.1.0"}, (1, 1, 0))

    def test_min_upgrade_from(self) -> None:
        self.assertEqual(install.min_upgrade_from(None), install.MIN_UPGRADE_FROM)
        self.assertEqual(install.min_upgrade_from({}), install.MIN_UPGRADE_FROM)
        self.assertEqual(install.min_upgrade_from({"min_upgrade_from": "1.1.0"}), (1, 1, 0))
        self.assertEqual(install.min_upgrade_from({"min_upgrade_from": 7}), install.MIN_UPGRADE_FROM)


class ReleaseUpgradeInfo(unittest.TestCase):
    """The release's binary answers; an old one (no such command), a missing
    one or garbage is None, so the installer falls back to its own."""

    def fake(self, d: Path, script: str) -> dict[str, Path]:
        b = d / "portitor-manager"
        b.write_text("#!/bin/sh\n" + script + "\n")
        b.chmod(b.stat().st_mode | stat.S_IXUSR)
        return {install.local_arch(): d}

    def test_answers(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            roots = self.fake(Path(t), 'echo \'{"version":"1.3.0","min_upgrade_from":"1.1.0","layout":3}\'')
            info = install.release_upgrade_info(roots)
        self.assertEqual(info and info["min_upgrade_from"], "1.1.0")

    def test_old_or_broken(self) -> None:
        for script in ('echo "unknown command" >&2; exit 1', "echo not json", "echo '[1]'"):
            with tempfile.TemporaryDirectory() as t:
                self.assertIsNone(install.release_upgrade_info(self.fake(Path(t), script)), script)
        self.assertIsNone(install.release_upgrade_info({}))
        self.assertIsNone(install.release_upgrade_info({"no-such-arch": Path("/nonexistent")}))


class DataDirs(unittest.TestCase):
    def plan(self, files: set[str], dry_run: bool = False) -> install.Plan:
        a = host("fw1")
        a.dry_run = dry_run

        def run(script: str, **_: object) -> subprocess.CompletedProcess[str]:
            name = script.rsplit("/", 1)[-1]
            return subprocess.CompletedProcess(script, 0 if name in files else 1, "", "")

        a.run = run  # type: ignore[method-assign]
        return install.Plan(web=None, agents=[a])

    def test_refuses_pre_100(self) -> None:
        with self.assertRaisesRegex(install.InstallError, "before 1.0.0"):
            install.check_data_dirs(self.plan({"candidate.json"}))

    def test_allows(self) -> None:
        install.check_data_dirs(self.plan({"layout.json", "candidate.json"}))
        install.check_data_dirs(self.plan(set()))

    def test_release_decides(self) -> None:
        # The release answers upgrade-info: its migrate on a copy decides...
        install.check_data_dirs(self.plan({"portitor.db"}), {"layout": 3})
        # ...but a dry run doesn't run that, so it is checked here.
        with self.assertRaises(install.InstallError):
            install.check_data_dirs(self.plan({"portitor.db"}, dry_run=True), {"layout": 3})


class Releases(unittest.TestCase):
    releases = [rel("v1.3.0", pre=True), rel("v1.2.1", broken="bad"), rel("v1.2.0"), rel("v1.1.0", archs=())]

    def test_broken_reason(self) -> None:
        self.assertEqual(install.broken_reason("Notes\n**Broken:** loses leases\n"), "loses leases")
        self.assertEqual(install.broken_reason("broken:"), "marked broken")
        self.assertEqual(install.broken_reason("nothing here"), "")

    def test_latest_and_pick(self) -> None:
        latest = install.latest_stable(self.releases)
        self.assertEqual(latest and latest.tag, "v1.2.0")
        latest = install.latest_stable(self.releases, include_pre=True)
        self.assertEqual(latest and latest.tag, "v1.3.0")
        self.assertEqual(install.pick_release(self.releases, "latest", False).tag, "v1.2.0")
        self.assertEqual(install.pick_release(self.releases, "1.1.0", False).tag, "v1.1.0")
        with self.assertRaises(install.InstallError):
            install.pick_release(self.releases, "v9.9.9", False)
        with self.assertRaises(install.InstallError):
            install.pick_release([rel("v1.0.0", pre=True)], "latest", False)

    def test_status(self) -> None:
        self.assertEqual(install.release_status(self.releases[2], "1.2.0", "v1.2.0"), "latest  current")
        self.assertEqual(install.release_status(self.releases[0], "1.2.0", "v1.2.0"), "newer  pre")
        self.assertEqual(install.release_status(self.releases[3], "1.2.0", "v1.2.0"), "older")
        self.assertEqual(install.release_status(self.releases[2], "v1.2.0-2-gabc", None), "local")
        self.assertIn("BROKEN: bad", install.release_status(self.releases[1], "1.2.0", None))

    def test_archives(self) -> None:
        self.assertEqual(install.missing_archs(self.releases[2], {"amd64", "arm64"}), ["arm64"])
        self.assertEqual(install.missing_archs(self.releases[3], {"amd64"}), ["amd64"])
        self.assertIsNotNone(self.releases[2].archive("amd64"))

    def test_list_json(self) -> None:
        """The agent's Updates page reads these fields: keep them stable."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            install.print_release_json(self.releases, {"agent": "1.1.0"}, {"amd64"}, include_pre=False)
        got = json.loads(out.getvalue())
        self.assertEqual(set(got), {"installed", "latest", "releases"})
        self.assertEqual(got["latest"], "v1.2.0")
        by = {r["tag"]: r for r in got["releases"]}
        self.assertEqual(set(by["v1.2.0"]),
                         {"tag", "date", "prerelease", "notes", "newer", "broken", "installable"})
        self.assertTrue(by["v1.2.0"]["newer"])
        self.assertFalse(by["v1.3.0"]["newer"])  # a prerelease without --pre
        self.assertFalse(by["v1.2.1"]["newer"])  # broken
        self.assertEqual(by["v1.2.1"]["broken"], "bad")
        self.assertFalse(by["v1.1.0"]["installable"])


class Plans(unittest.TestCase):
    def test_order_agents(self) -> None:
        a, b, c = host("fw1"), host("fw2"), host("fw3")
        nodes = {"fw1": {"node": "primary"}, "fw2": {"node": "secondary"}, "fw3": {}}
        with mock.patch.object(install, "ha_status", lambda h: nodes[h.name]):
            order, note, paired = install.order_agents([a, b, c])
        self.assertEqual([h.name for h in order], ["fw2", "fw1", "fw3"])
        self.assertIn("secondaries first", note)
        self.assertEqual(paired, {"fw1", "fw2"})

    def test_order_no_pair(self) -> None:
        a, b = host("fw1"), host("fw2")
        with mock.patch.object(install, "ha_status", return_value={}):
            order, note, paired = install.order_agents([a, b])
        self.assertEqual([h.name for h in order], ["fw1", "fw2"])
        self.assertEqual((note, paired), ("", set()))

    def test_agent_keys_and_archs(self) -> None:
        a, b = host("fw1"), host("fw2")
        plan = install.Plan(web=host("mgr"), agents=[a, b])
        self.assertEqual(install.agent_key(a, first=True), "agent")
        self.assertEqual(install.agent_key(b), "agent fw2")
        archs = {"web": "amd64", "agent fw1": "amd64", "agent fw2": "arm64"}
        self.assertEqual(install.needed_archs(plan, archs),
                         {"amd64": {"portitor-manager", "portitor-agent"}, "arm64": {"portitor-agent"}})
        self.assertEqual(install.primary_version({"web": "1.2.0", "agent": "1.1.0"}), "1.2.0")
        self.assertEqual(install.primary_version({}), "not installed")

    def test_firewalls_from_manager(self) -> None:
        """The manager's firewalls by their URLs' hosts, its own as itself,
        and their cluster peers, each once."""
        web = host("mgr")
        peers = {"fw1": "https://fw1b:8443\n", "fw1b": "https://fw1:8443\n"}

        def run(self: install.Host, script: str, **_: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(script, 0, peers.get(self.name, ""), "")

        with mock.patch.object(install, "manager_installed", return_value=True), \
             mock.patch.object(install, "portal_firewalls",
                               return_value=[("a", "https://fw1:8443"), ("me", "https://127.0.0.1:8443")]), \
             mock.patch.object(install, "is_local_address", return_value=False), \
             mock.patch.object(install.Host, "run", run):
            self.assertEqual(install.agent_hosts_from_settings(web), ["fw1", "mgr", "fw1b"])

    def test_host_argv(self) -> None:
        remote = host("fw1")
        argv = remote.argv("echo 'hi'", root=True)
        self.assertEqual(argv[0], "ssh")
        self.assertIn("portitor@fw1", argv)
        self.assertTrue(argv[-1].startswith("sudo -n sh -c "))
        remote.ssh_user = "root"
        self.assertTrue(remote.argv("true", root=True)[-1].startswith("sh -c "))
        with mock.patch.object(install, "need_sudo", return_value=True):
            self.assertEqual(host("localhost", local=True).argv("true", root=True), ["sudo", "sh", "-c", "true"])
            self.assertEqual(host("localhost", local=True).argv("true", root=False), ["sh", "-c", "true"])


class Arguments(unittest.TestCase):
    def fails(self, *argv: str) -> None:
        with mock.patch.object(install, "main_release") as m, self.assertRaises(install.InstallError):
            install.main(list(argv))
        m.assert_not_called()

    def test_exclusions(self) -> None:
        self.fails("--agent", "fw1", "--no-agent")
        self.fails("--this-host", "--manager")
        self.fails("--skip-build")
        self.fails("--source", "--local", "x.tar.gz")
        self.fails("--source", "--install", "v1.2.0")
        self.fails("--json")
        self.fails("--self-update", "--skip-self-update")

    def test_parse(self) -> None:
        a = install.parse_args(["--install", "v1.2.0", "--manager", "--agent", "fw1,fw2", "--agent", "fw3"])
        self.assertEqual((a.install, a.web, a.agent), ("v1.2.0", "localhost", ["fw1,fw2", "fw3"]))
        self.assertEqual(install.parse_args(["--manager", "gui"]).web, "gui")

    def test_make_plan_agents(self) -> None:
        """--agent hosts split on commas, one machine by two names once."""
        args = argparse.Namespace(this_host=False, web=None, agent=["fw1,fw2", "fw1"], no_agent=False,
                                  ssh_user="portitor", dry_run=True)
        with mock.patch.object(install, "is_local_address", return_value=False), \
             mock.patch.object(install, "check_ssh"), \
             mock.patch.object(install, "ha_status", return_value={}):
            plan = install.make_plan(args)
        self.assertEqual([a.name for a in plan.agents], ["fw1", "fw2"])
        self.assertIsNone(plan.web)


class SelfUpdate(unittest.TestCase):
    def test_installer_version(self) -> None:
        self.assertEqual(install.installer_version_of(b"x = 1\nINSTALLER_VERSION = 42\n"), 42)
        self.assertEqual(install.installer_version_of(b"nothing"), 0)
        here = Path(install.__file__).read_bytes()
        self.assertEqual(install.installer_version_of(here), install.INSTALLER_VERSION)
        self.assertTrue(install.looks_like_installer(here))
        self.assertFalse(install.looks_like_installer(b"def main(:\n portitor"))
        self.assertFalse(install.looks_like_installer(b"print('hello')"))

    def test_release_installer_argv(self) -> None:
        """The release's own installer gets this one's options, its --install
        pinned to the chosen tag, and decides nothing again."""
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            src = Path(install.__file__).read_text()
            newer = src.replace(f"INSTALLER_VERSION = {install.INSTALLER_VERSION}",
                                f"INSTALLER_VERSION = {install.INSTALLER_VERSION + 1}")
            (root / "install.py").write_text(newer)
            argv = ["install.py", "--install=latest", "--manager", "--self-update", "-y"]
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.dict(os.environ, {}, clear=False) as env, \
                 mock.patch.object(install.subprocess, "run",
                                   return_value=subprocess.CompletedProcess([], 0)) as run:
                env.pop(install.PINNED_ENV, None)
                rc = install.run_release_installer(rel("v1.3.0"), root, root)
            self.assertEqual(rc, 0)
            cmd = run.call_args.args[0]
            self.assertEqual(cmd[2:], ["--manager", "-y", "--install", "v1.3.0"])
            self.assertEqual(run.call_args.kwargs["env"][install.PINNED_ENV], "1")

    def test_older_release_installer_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            src = Path(install.__file__).read_text()
            (root / "install.py").write_text(
                src.replace(f"INSTALLER_VERSION = {install.INSTALLER_VERSION}", "INSTALLER_VERSION = 1"))
            with mock.patch.dict(os.environ, {}, clear=False) as env, \
                 contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                env.pop(install.PINNED_ENV, None)
                self.assertIsNone(install.run_release_installer(rel("v1.3.0"), root, root))


class Files(unittest.TestCase):
    def test_marked_block(self) -> None:
        b, e = install.APPARMOR_BEGIN, install.APPARMOR_END
        once = install.replace_marked_block("a\n\n", b, e, "x\n")
        self.assertEqual(once, f"a\n\n{b}\nx\n{e}\n")
        self.assertEqual(install.replace_marked_block(once, b, e, "y"), f"a\n\n{b}\ny\n{e}\n")
        self.assertEqual(install.replace_marked_block("", b, e, "x"), f"{b}\nx\n{e}\n")

    def test_sysctl_and_units(self) -> None:
        self.assertEqual(install.sysctl_lines("# c\n; c\nnet.a = 1\nkernel.b=2 3\nbad\n"),
                         [("net.a", "1"), ("kernel.b", "2 3")])
        self.assertEqual(install.normalize_unit("[Unit]  \r\nA=1\n\n\n"), "[Unit]\nA=1\n")


if __name__ == "__main__":
    unittest.main()
