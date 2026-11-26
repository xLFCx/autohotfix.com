# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Real pip change with a restart pickup, and its rollback, against a disposable lab host.

Runs only when every AHF_LAB_* is set. Decisions 0016 (precheck before restart), 0019 (verify the
pickup), 0022 (roll back on any failure after the install) and 0026 (a proven rollback holds
nothing) are exercised for real. Case A is a passing change whose unit is restarted; case B has a
precheck that fails, so the install is rolled back and nothing is restarted. Everything
host-specific comes from the environment. The lab is always restored (package, manifest,
backups, markers, a restart of the unit and a wait for health 200) and asserted; restore errors
are reported even when the test body itself failed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from autohotfix.approve import bootstrap
from autohotfix.config.model import Apt, Host, Windows
from autohotfix.state.store import Store
from autohotfix.target.runner import SshRunner
from autohotfix.versions import normalize_name
from tests.test_minors import _full

_VARS = (
    "AHF_LAB_HOST",
    "AHF_LAB_KEY",
    "AHF_LAB_KNOWN_HOSTS",
    "AHF_LAB_TREE",
    "AHF_LAB_OWNER",
    "AHF_LAB_PKG",
    "AHF_LAB_UNIT",
    "AHF_LAB_HEALTH",
)
pytestmark = pytest.mark.skipif(
    not all(os.environ.get(v) for v in _VARS), reason="AHF_LAB_* not set"
)


HEALTH_WAIT_S = 60


def _import_name(pkg: str) -> str:
    """The module the precheck imports: the normalised project name, '-' -> '_'."""
    return normalize_name(pkg.partition("==")[0]).replace("-", "_")


def copy_key_0600(src: str | os.PathLike, dst: Path) -> None:
    """Copy the lab key into a new file created 0600 (O_EXCL: never replaces one)."""
    data = Path(src).read_bytes()
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _body_then_restore(body: Callable[[], None], restore: Callable[[], list[str]]) -> None:
    """Run ``body``, then ALWAYS ``restore`` (once). Restore errors are never lost: with a
    body error they are reported together (pytest.fail, chained to the body error; an
    interrupt keeps its type and carries them as a note); alone they fail the test."""
    try:
        body()
    except BaseException as e:
        try:
            errors = restore()
        except Exception as r:  # noqa: BLE001 - a restore that raised is a restore error
            errors = [f"restore: {type(r).__name__}: {r}"]
        if not errors:
            raise
        if not isinstance(e, Exception):
            e.add_note(f"restore errors: {errors}")
            raise
        msg = f"test body failed: {type(e).__name__}: {e}\nrestore errors: {errors}"
        raise pytest.fail.Exception(msg) from e
    try:
        errors = restore()
    except Exception as r:  # noqa: BLE001
        errors = [f"restore: {type(r).__name__}: {r}"]
    if errors:
        pytest.fail(f"restore errors: {errors}")


def _lab_host() -> Host:
    return Host(
        id="lab", addr=os.environ["AHF_LAB_HOST"], ssh_user="root", sudo=False, os="debian",
        approved=True, paused_until=None, windows=Windows((), (), "UTC"), reboot="ask",
        reboot_group=None, hypervisor=None, apt=Apt(True, (), ()), trees=(), units=(),
        web=(), low_risk_during_watch=False,
    )  # fmt: skip


def _config(root: Path, precheck: str) -> tuple[Path, Path]:
    """A temp config dir and state DB of its own, with the lab unit declared."""
    root.mkdir()
    doc = _full()
    h = doc["hosts"][0]
    h.update(id="lab", addr=os.environ["AHF_LAB_HOST"], ssh_user="root", sudo=False)
    h.update(approved=True, paused_until=None, hypervisor=None, web=[])
    unit = os.environ["AHF_LAB_UNIT"]
    h["units"] = [
        {
            "name": unit,
            "pickup": "restart",
            "precheck": precheck,
            "health": [{"url": os.environ["AHF_LAB_HEALTH"], "expect": 200}],
        }
    ]
    h["trees"] = [
        {
            "path": os.environ["AHF_LAB_TREE"],
            "kind": "pip",
            "owner": os.environ["AHF_LAB_OWNER"],
            "units": [unit],
            "manifest": "requirements.txt",
            "enabled": True,
        }
    ]
    doc["global"]["min_release_age_h"] = 24
    cfg, db = root / "cfg", root / "state.db"
    store = Store(db)
    try:
        bootstrap(cfg, doc, "lab-test", store)
    finally:
        store.close()
    return cfg, db


def _cli(cfg: Path, db: Path, tag: str) -> tuple[int, dict]:
    name, _, ver = os.environ["AHF_LAB_PKG"].partition("==")
    argv = [sys.executable, "-m", "autohotfix", "lane", "pip", "--config-dir", str(cfg)]
    argv += ["--state", str(db), "--host", "lab", "--tree", os.environ["AHF_LAB_TREE"]]
    argv += ["--pkg", f"{name}=={ver}", "--tag", tag]
    argv += ["--key", os.environ["AHF_LAB_KEY"], "--known-hosts", os.environ["AHF_LAB_KNOWN_HOSTS"]]
    p = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=1800)
    assert p.stdout.strip(), f"no JSON on stdout; rc={p.returncode} stderr={p.stderr[-500:]}"
    return p.returncode, json.loads(p.stdout)


def test_restart_pickup_passes_and_failed_precheck_rolls_back(tmp_path):
    """decisions 0016, 0019, 0022, 0026: a real restart pickup, then a real rollback."""
    tree, owner = os.environ["AHF_LAB_TREE"], os.environ["AHF_LAB_OWNER"]
    unit, health = os.environ["AHF_LAB_UNIT"], os.environ["AHF_LAB_HEALTH"]
    name, _, want = os.environ["AHF_LAB_PKG"].partition("==")
    manifest = f"{tree}/requirements.txt"
    py = f"{tree}/venv/bin/python"
    r = SshRunner(
        _lab_host(), Path(os.environ["AHF_LAB_KEY"]), Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
    )

    def installed() -> str:
        code = f"import importlib.metadata as m; print(m.version({name!r}))"
        res = r.run([py, "-I", "-c", code], as_user=owner)
        assert res.rc == 0 and res.stdout.strip(), res.stderr
        return res.stdout.decode().strip()

    def read_manifest() -> bytes:
        res = r.run(["cat", "--", manifest], as_user=owner)
        assert res.rc == 0 and res.stdout, f"cannot read the manifest: {res.stderr!r}"
        return res.stdout

    def main_pid() -> str:
        res = r.run(["systemctl", "show", "-p", "MainPID", "--value", unit])
        pid = res.stdout.decode().strip()
        assert res.rc == 0 and pid.isdigit() and pid != "0", (res.rc, res.stdout, res.stderr)
        return pid

    def health_code() -> str:
        cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "10", health]
        res = r.run(cmd)
        return res.stdout.decode().strip()

    def restore(label: str, argv: list[str], errors: list[str], user=owner, **kw) -> None:
        try:
            res = r.run(argv, as_user=user, **kw)
            if res.rc != 0:
                errors.append(f"{label}: rc {res.rc} {res.stderr[-200:]!r}")
        except Exception as e:  # noqa: BLE001 - keep restoring the rest
            errors.append(f"{label}: {type(e).__name__}: {e}")

    def put_back(errors: list[str]) -> None:
        pipcmd = [py, "-I", "-m", "pip", "install", "--no-deps", "--only-binary=:all:"]
        pipcmd += ["--no-input", "--disable-pip-version-check", f"{name}=={orig_version}"]
        restore("pip", pipcmd, errors, timeout=600)
        restore("manifest", ["tee", "--", manifest], errors, input=orig_manifest)

    def restore_all() -> list[str]:
        """Package, manifest, backups, markers; then restart the unit on the old code and
        wait for health 200. Returns the errors (never raises)."""
        errors: list[str] = []
        put_back(errors)
        for t in tags:
            restore("backup", ["sh", "-c", f'rm -f -- "$1".bak.*-{t}', "sh", manifest], errors)
            restore("marker", ["rm", "-f", "--", f"{tree}/.autohotfix-marker-{t}"], errors)
        restore("restart", ["systemctl", "restart", "--", unit], errors, user=None, timeout=120)
        code = ""
        for _ in range(HEALTH_WAIT_S):
            try:
                code = health_code()
            except Exception as e:  # noqa: BLE001
                code = f"{type(e).__name__}: {e}"
            if code == "200":
                break
            time.sleep(1)
        if code != "200":
            errors.append(f"health after restart: {code!r} after {HEALTH_WAIT_S}s")
        return errors

    # Every original read is checked BEFORE anything is changed.
    orig_manifest = read_manifest()
    orig_version = installed()
    assert orig_version != want, f"lab already at {want}; nothing to change"
    assert health_code() == "200", "lab app is not healthy before the test"
    tags = ("labpa", "labpb")
    mod = _import_name(os.environ["AHF_LAB_PKG"])

    def cases() -> None:
        # Case A: passing change, restart pickup.
        cfg, db = _config(tmp_path / "a", f'{py} -c "import {mod}"')
        pid_a = main_pid()
        rc, res = _cli(cfg, db, tags[0])
        assert rc == 0 and res["outcome"] == "passed", res
        assert res["rollback"] == "not_needed" and res["host_hold"] is False, res
        assert res["all_checks_ran"] is True, res
        assert installed() == want
        assert main_pid() != pid_a, "unit was not restarted"
        assert health_code() == "200"
        errors: list[str] = []
        put_back(errors)
        assert not errors, errors
        assert installed() == orig_version and read_manifest() == orig_manifest

        # Case B: the precheck fails after the install, so it is rolled back, nothing restarted.
        cfg, db = _config(tmp_path / "b", f'{py} -c "raise SystemExit(1)"')
        pid_b = main_pid()
        rc, res = _cli(cfg, db, tags[1])
        assert rc == 1, res
        assert res["rollback"] == "ok" and res["host_hold"] is False, res
        assert installed() == orig_version
        assert read_manifest() == orig_manifest
        assert main_pid() == pid_b, "unit was restarted in case B"

    _body_then_restore(cases, restore_all)
    assert installed() == orig_version
    assert read_manifest() == orig_manifest
    state = r.run(["systemctl", "is-active", unit])
    assert state.stdout.decode().strip() == "active", state.stdout
    assert health_code() == "200"
    left = r.run(["sh", "-c", 'ls -a "$1" | grep -E "bak|marker" || true', "sh", tree])
    assert left.stdout.strip() == b"", left.stdout
