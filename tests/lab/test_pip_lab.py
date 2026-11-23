# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Real pip lane run against a disposable lab host. Runs only when every AHF_LAB_* is set.

Everything host-specific comes from the environment; nothing is hard-coded here. The test
restores the lab (package version, manifest bytes, backup, marker) in a finally block and then
asserts the restore.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from autohotfix.approve import bootstrap
from autohotfix.config.model import Apt, Host, Windows
from autohotfix.state.store import Store
from autohotfix.target.runner import SshRunner
from tests.test_minors import _full

_VARS = (
    "AHF_LAB_HOST",
    "AHF_LAB_KEY",
    "AHF_LAB_KNOWN_HOSTS",
    "AHF_LAB_TREE",
    "AHF_LAB_OWNER",
    "AHF_LAB_PKG",
)
pytestmark = pytest.mark.skipif(
    not all(os.environ.get(v) for v in _VARS), reason="AHF_LAB_* not set"
)


def _lab_host() -> Host:
    return Host(
        id="lab", addr=os.environ["AHF_LAB_HOST"], ssh_user="root", sudo=False, os="debian",
        approved=True, paused_until=None, windows=Windows((), (), "UTC"), reboot="ask",
        reboot_group=None, hypervisor=None, apt=Apt(True, (), ()), trees=(), units=(),
        web=(), low_risk_during_watch=False,
    )  # fmt: skip


def _config(tmp_path: Path) -> Path:
    doc = _full()
    h = doc["hosts"][0]
    h.update(id="lab", addr=os.environ["AHF_LAB_HOST"], ssh_user="root", sudo=False)
    h.update(approved=True, paused_until=None, hypervisor=None, units=[], web=[])
    h["trees"] = [
        {
            "path": os.environ["AHF_LAB_TREE"],
            "kind": "pip",
            "owner": os.environ["AHF_LAB_OWNER"],
            "units": [],
            "manifest": "requirements.txt",
            "enabled": True,
        }
    ]
    doc["global"]["min_release_age_h"] = 24
    cfg = tmp_path / "cfg"
    store = Store(tmp_path / "state.db")
    try:
        bootstrap(cfg, doc, "lab-test", store)
    finally:
        store.close()
    return cfg


def _cli(tmp_path: Path, cfg: Path, *extra: str) -> tuple[int, dict]:
    name, _, ver = os.environ["AHF_LAB_PKG"].partition("==")
    argv = [sys.executable, "-m", "autohotfix", "lane", "pip", "--config-dir", str(cfg)]
    argv += ["--state", str(tmp_path / "state.db"), "--host", "lab"]
    argv += ["--tree", os.environ["AHF_LAB_TREE"], "--pkg", f"{name}=={ver}"]
    argv += ["--key", os.environ["AHF_LAB_KEY"], "--known-hosts", os.environ["AHF_LAB_KNOWN_HOSTS"]]
    p = subprocess.run([*argv, *extra], check=False, capture_output=True, text=True, timeout=1800)
    assert p.stdout.strip(), f"no JSON on stdout; rc={p.returncode} stderr={p.stderr[-500:]}"
    return p.returncode, json.loads(p.stdout)


def test_pip_lane_plan_then_apply_then_restore(tmp_path):
    tree, owner = os.environ["AHF_LAB_TREE"], os.environ["AHF_LAB_OWNER"]
    name, _, _ = os.environ["AHF_LAB_PKG"].partition("==")
    manifest = f"{tree}/requirements.txt"
    r = SshRunner(
        _lab_host(), Path(os.environ["AHF_LAB_KEY"]), Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
    )
    py = f"{tree}/venv/bin/python"

    def installed() -> str:
        code = f"import importlib.metadata as m; print(m.version({name!r}))"
        res = r.run([py, "-I", "-c", code], as_user=owner)
        assert res.rc == 0, res.stderr
        return res.stdout.decode().strip()

    orig_manifest = r.run(["cat", "--", manifest], as_user=owner).stdout
    orig_version = installed()
    tag = "labtest"
    backup = None
    try:
        cfg = _config(tmp_path)
        rc, plan = _cli(tmp_path, cfg, "--plan-only")
        assert rc == 0 and plan["outcome"] == "passed"
        norm = name.lower().replace("_", "-")
        assert [c for c in plan["changes"] if c["name"] == norm], plan["changes"]
        assert (
            installed() == orig_version
            and r.run(["cat", "--", manifest], as_user=owner).stdout == orig_manifest
        )

        rc, res = _cli(tmp_path, cfg, "--tag", tag)
        backup = (res.get("backups") or [None])[0]
        assert rc == 0 and res["outcome"] == "passed", res
        assert installed() == os.environ["AHF_LAB_PKG"].partition("==")[2]
    finally:
        # Restore the lab: package, manifest, backup, marker.
        r.run(
            [py, "-I", "-m", "pip", "install", "--no-deps", "--only-binary=:all:", "--no-input",
             "--disable-pip-version-check", f"{name}=={orig_version}"],
            as_user=owner, timeout=600,
        )  # fmt: skip
        r.run(["tee", "--", manifest], as_user=owner, input=orig_manifest)
        if backup:
            r.run(["rm", "-f", "--", backup], as_user=owner)
        r.run(["rm", "-f", "--", f"{tree}/.autohotfix-marker-{tag}"], as_user=owner)
    assert installed() == orig_version
    assert r.run(["cat", "--", manifest], as_user=owner).stdout == orig_manifest
