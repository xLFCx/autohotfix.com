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
        assert res.rc == 0 and res.stdout.strip(), res.stderr
        return res.stdout.decode().strip()

    def read_manifest() -> bytes:
        res = r.run(["cat", "--", manifest], as_user=owner)
        assert res.rc == 0 and res.stdout, f"cannot read the manifest: {res.stderr!r}"
        return res.stdout

    # Every original read is checked BEFORE anything is changed: a failed read must never
    # become the "original" that the restore writes back.
    orig_manifest = read_manifest()
    orig_version = installed()
    tag = "labtest"
    want = os.environ["AHF_LAB_PKG"].partition("==")[2]
    try:
        cfg = _config(tmp_path)
        rc, plan = _cli(tmp_path, cfg, "--plan-only")
        assert rc == 0 and plan["mode"] == "preview", plan
        assert plan["decision"]["verdict"] == "apply", plan["decision"]
        norm = name.lower().replace("_", "-")
        assert [c for c in plan["changes"] if c["name"] == norm], plan["changes"]
        assert installed() == orig_version and read_manifest() == orig_manifest

        rc, res = _cli(tmp_path, cfg, "--tag", tag)
        assert rc == 0 and res["outcome"] == "passed", res
        assert installed() == want
    finally:
        errors: list[str] = []

        def restore(label: str, argv: list[str], **kw) -> None:
            try:
                res = r.run(argv, as_user=owner, **kw)
                if res.rc != 0:
                    errors.append(f"{label}: rc {res.rc} {res.stderr[-200:]!r}")
            except Exception as e:  # noqa: BLE001 - keep restoring the rest
                errors.append(f"{label}: {type(e).__name__}: {e}")

        pipcmd = [py, "-I", "-m", "pip", "install", "--no-deps", "--only-binary=:all:"]
        pipcmd += ["--no-input", "--disable-pip-version-check", f"{name}=={orig_version}"]
        restore("pip", pipcmd, timeout=600)
        restore("manifest", ["tee", "--", manifest], input=orig_manifest)
        restore("backup", ["sh", "-c", f'rm -f -- "$1".bak.*-{tag}', "sh", manifest])
        restore("marker", ["rm", "-f", "--", f"{tree}/.autohotfix-marker-{tag}"])
    assert not errors, errors
    assert installed() == orig_version
    assert read_manifest() == orig_manifest
    left = r.run(
        ["sh", "-c", f'ls -a "$1" | grep -E "bak.*{tag}|marker-{tag}" || true', "sh", tree]
    )
    assert left.stdout.strip() == b"", left.stdout
