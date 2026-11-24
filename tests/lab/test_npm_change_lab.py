# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Real npm change with a restart pickup, and its rollback, against a disposable lab host.

Runs only when every AHF_LAB_* below is set. Decisions 0003 (outcomes), 0007 (backups beside the
manifests), 0009 and 0010 (the lock is the plan), 0014 (precheck argv), 0015 (resolve in a temp
copy), 0016 (precheck before restart), 0017 (restart pickup), 0019 (verify the pickup), 0020
(measured, not asserted), 0021 (a check that did not run is no pass), 0022 (roll back on any
failure after the install), 0026 (a proven rollback holds nothing) and 0043 (every value is its
own argv element) are exercised for real. Case A is a passing change whose unit is restarted;
case B has a failing precheck, so both manifests are rolled back byte-identical and nothing is
restarted. Everything host-specific comes from the environment. The lab is always restored
(manifests, ``npm ci``, backups, markers, a restart and a wait for health 200) and asserted;
restore errors are reported even when the test body itself failed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from autohotfix.approve import bootstrap
from autohotfix.state.store import Store
from autohotfix.target.runner import SshRunner
from tests.lab.test_change_lab import HEALTH_WAIT_S, _body_then_restore, _lab_host
from tests.test_minors import _full

_VARS = (
    "AHF_LAB_HOST",
    "AHF_LAB_KEY",
    "AHF_LAB_KNOWN_HOSTS",
    "AHF_LAB_NPM_TREE",
    "AHF_LAB_OWNER",
    "AHF_LAB_NPM_PKG",
    "AHF_LAB_NPM_UNIT",
    "AHF_LAB_NPM_HEALTH",
)
pytestmark = pytest.mark.skipif(
    not all(os.environ.get(v) for v in _VARS), reason="AHF_LAB_* not set"
)


def _config(root: Path, precheck: str) -> tuple[Path, Path]:
    """A temp config dir and state DB of its own, with the lab unit and npm tree declared."""
    root.mkdir()
    doc = _full()
    h = doc["hosts"][0]
    h.update(id="lab", addr=os.environ["AHF_LAB_HOST"], ssh_user="root", sudo=False)
    h.update(approved=True, paused_until=None, hypervisor=None, web=[])
    unit = os.environ["AHF_LAB_NPM_UNIT"]
    h["units"] = [
        {
            "name": unit,
            "pickup": "restart",
            "precheck": precheck,
            "health": [{"url": os.environ["AHF_LAB_NPM_HEALTH"], "expect": 200}],
        }
    ]
    h["trees"] = [
        {
            "path": os.environ["AHF_LAB_NPM_TREE"],
            "kind": "npm",
            "owner": os.environ["AHF_LAB_OWNER"],
            "units": [unit],
            "manifest": "package.json",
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
    argv = [sys.executable, "-m", "autohotfix", "lane", "npm", "--config-dir", str(cfg)]
    argv += ["--state", str(db), "--host", "lab", "--tree", os.environ["AHF_LAB_NPM_TREE"]]
    argv += ["--pkg", os.environ["AHF_LAB_NPM_PKG"], "--tag", tag]
    argv += ["--key", os.environ["AHF_LAB_KEY"], "--known-hosts", os.environ["AHF_LAB_KNOWN_HOSTS"]]
    p = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=1800)
    assert p.stdout.strip(), f"no JSON on stdout; rc={p.returncode} stderr={p.stderr[-500:]}"
    return p.returncode, json.loads(p.stdout)


def test_npm_restart_pickup_passes_and_failed_precheck_rolls_back(tmp_path):
    """decisions 0016, 0017, 0019, 0022, 0026: a real npm restart pickup, then a rollback."""
    tree, owner = os.environ["AHF_LAB_NPM_TREE"], os.environ["AHF_LAB_OWNER"]
    unit, health = os.environ["AHF_LAB_NPM_UNIT"], os.environ["AHF_LAB_NPM_HEALTH"]
    name, _, want = os.environ["AHF_LAB_NPM_PKG"].rpartition("@")
    manifest, lock = f"{tree}/package.json", f"{tree}/package-lock.json"
    r = SshRunner(
        _lab_host(), Path(os.environ["AHF_LAB_KEY"]), Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
    )

    def read(path: str) -> bytes:
        res = r.run(["cat", "--", path], as_user=owner)
        assert res.rc == 0 and res.stdout, f"cannot read {path}: {res.stderr!r}"
        return res.stdout

    def node(expr: str) -> str:
        res = r.run(["node", "-p", expr], as_user=owner)
        assert res.rc == 0 and res.stdout.strip(), res.stderr
        return res.stdout.decode().strip()

    def installed() -> str:
        return node(f"require({tree + '/node_modules/' + name + '/package.json'!r}).version")

    def spec() -> str:
        return node(f"require({manifest!r}).dependencies[{name!r}]")

    def main_pid() -> str:
        res = r.run(["systemctl", "show", "-p", "MainPID", "--value", unit])
        pid = res.stdout.decode().strip()
        assert res.rc == 0 and pid.isdigit() and pid != "0", (res.rc, res.stdout, res.stderr)
        return pid

    def health_code() -> str:
        cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "10", health]
        return r.run(cmd).stdout.decode().strip()

    def restore(label: str, argv: list[str], errors: list[str], user=owner, **kw) -> None:
        try:
            res = r.run(argv, as_user=user, **kw)
            if res.rc != 0:
                errors.append(f"{label}: rc {res.rc} {res.stderr[-200:]!r}")
        except Exception as e:  # noqa: BLE001 - keep restoring the rest
            errors.append(f"{label}: {type(e).__name__}: {e}")

    def put_back(errors: list[str]) -> None:
        restore("manifest", ["tee", "--", manifest], errors, input=orig_manifest)
        restore("lock", ["tee", "--", lock], errors, input=orig_lock)
        # npm ci needs the tree as cwd; run it through sh -c with cd, as the owner.
        ci = ["sh", "-c", 'cd "$1" && npm ci --no-audit --no-fund --ignore-scripts', "sh", tree]
        restore("npm ci", ci, errors, timeout=900)

    def restore_all() -> list[str]:
        """Manifests, npm ci, backups, markers; then restart the unit and wait for health 200.
        Returns the errors (never raises)."""
        errors: list[str] = []
        put_back(errors)
        for t in tags:
            for f in (manifest, lock):
                restore("backup", ["sh", "-c", 'rm -f -- "$1".bak.*-"$2"', "sh", f, t], errors)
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
    orig_manifest, orig_lock = read(manifest), read(lock)
    orig_version, orig_spec = installed(), spec()
    assert orig_version != want and orig_spec != want, f"lab already at {want}; nothing to change"
    assert health_code() == "200", "lab app is not healthy before the test"
    tags = ("labna", "labnb")
    req = f"{tree}/node_modules/{name}"

    def cases() -> None:
        # Case A: passing change, restart pickup.
        cfg, db = _config(tmp_path / "a", f"node -e \"require('{req}')\"")
        pid_a = main_pid()
        rc, res = _cli(cfg, db, tags[0])
        assert rc == 0 and res["outcome"] == "passed", res
        assert res["rollback"] == "not_needed" and res["host_hold"] is False, res
        assert res["all_checks_ran"] is True, res
        assert installed() == want and spec() == want
        assert main_pid() != pid_a, "unit was not restarted"
        assert health_code() == "200"
        errors: list[str] = []
        put_back(errors)
        assert not errors, errors
        assert installed() == orig_version
        assert read(manifest) == orig_manifest and read(lock) == orig_lock

        # Case B: the precheck fails after the install; both manifests roll back, no restart.
        cfg, db = _config(tmp_path / "b", 'node -e "process.exit(1)"')
        pid_b = main_pid()
        rc, res = _cli(cfg, db, tags[1])
        assert rc == 1, res
        assert res["rollback"] == "ok" and res["host_hold"] is False, res
        assert read(manifest) == orig_manifest and read(lock) == orig_lock
        assert installed() == orig_version
        assert main_pid() == pid_b, "unit was restarted in case B"

    _body_then_restore(cases, restore_all)
    assert installed() == orig_version and spec() == orig_spec
    assert read(manifest) == orig_manifest and read(lock) == orig_lock
    state = r.run(["systemctl", "is-active", unit])
    assert state.stdout.decode().strip() == "active", state.stdout
    assert health_code() == "200"
    left = r.run(["sh", "-c", 'ls -a "$1" | grep -E "bak|marker" || true', "sh", tree])
    assert left.stdout.strip() == b"", left.stdout
    tmpd = r.run(
        ["sh", "-c", 'find /tmp -maxdepth 1 -name "tmp.*" -user "$1" || true', "sh", owner]
    )
    assert tmpd.stdout.strip() == b"", tmpd.stdout
