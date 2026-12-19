# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Tests of portitor-setup's logic that needs no host: the roles'
interfaces found again after a NIC is renamed. Run by `make test-setup`
(stdlib alone: textual and rich are stubbed, as no page is shown)."""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path


class _Meta(type):
    def __getattr__(cls, name: str) -> type:
        return _Stub


class _Stub(metaclass=_Meta):
    """Stands in for any textual name: a base class, a decorator, a call."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        pass

    def __call__(self, f: object) -> object:
        return f


def _stub_module(name: str) -> None:
    mod = types.ModuleType(name)
    mod.__getattr__ = lambda attr: _Stub  # type: ignore[method-assign]
    sys.modules[name] = mod


for _m in ("rich", "rich.cells", "textual", "textual.app", "textual.binding", "textual.containers",
           "textual.screen", "textual.widget", "textual.widgets", "textual.widgets.option_list"):
    _stub_module(_m)

_path = Path(__file__).resolve().parent.parent / "iso" / "portitor-setup.py"
_spec = importlib.util.spec_from_file_location("portitor_setup", _path)
assert _spec and _spec.loader
setup = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(setup)


def nic(name: str, perm: str) -> dict:
    return {"name": name, "mac": perm, "perm": perm}


class ResolveNICs(unittest.TestCase):
    def test_renamed_found_by_mac(self) -> None:
        state = {"wan": "ens18", "wan_mac": "52:54:00:00:00:01", "lan": "ens19", "lan_mac": "52:54:00:00:00:02"}
        out = setup.resolve_nics(state, [nic("outside", "52:54:00:00:00:01"), nic("inside", "52:54:00:00:00:02")], [])
        self.assertEqual((out["wan"], out["lan"]), ("outside", "inside"))
        self.assertEqual(out["missing_nics"], [])

    def test_old_state_found_by_agent_names(self) -> None:
        state = {"wan": "ens18", "lan": "ens19"}
        agent = [{"mac": "52:54:00:00:00:01", "name": "outside", "names": ["outside", "ens18"]}]
        out = setup.resolve_nics(state, [nic("outside", "52:54:00:00:00:01"), nic("ens19", "52:54:00:00:00:02")], agent)
        self.assertEqual((out["wan"], out["lan"]), ("outside", "ens19"))
        self.assertEqual(out["lan_mac"], "52:54:00:00:00:02")

    def test_old_state_found_by_udev_name(self) -> None:
        # Renamed twice: the agent no longer lists ens18.
        state = {"wan": "ens18"}
        agent = [{"mac": "52:54:00:00:00:01", "name": "wan", "names": ["wan", "outside"]}]
        present = [{**nic("wan", "52:54:00:00:00:01"), "kernel": ["enp0s18", "ens18"]}]
        out = setup.resolve_nics(state, present, agent)
        self.assertEqual(out["wan"], "wan")
        self.assertEqual(out["wan_mac"], "52:54:00:00:00:01")

    def test_name_taken_by_another_nic(self) -> None:
        # The saved NIC is gone; another one has its old name now.
        state = {"wan": "wan", "wan_mac": "52:54:00:00:00:01"}
        out = setup.resolve_nics(state, [nic("wan", "52:54:00:00:00:09")], [])
        self.assertEqual(out["wan"], "")
        self.assertEqual(out["missing_nics"], ["wan"])

    def test_gone_mgmt_is_asked_again(self) -> None:
        a = {"role": "primary", "cluster": False}
        hidden = [k for k, _ in setup.nic_roles(a, True, {"mgmt": "mgmt", "ha_link": "cluster"})]
        self.assertNotIn("mgmt", hidden)
        shown = [k for k, _ in setup.nic_roles(a, True, {"mgmt": "", "ha_link": "cluster"})]
        self.assertIn("mgmt", shown)
        self.assertNotIn("ha_link", shown)


if __name__ == "__main__":
    unittest.main()
