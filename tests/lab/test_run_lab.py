# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A real scheduled `autohotfix run` against a disposable lab host (decisions 0029, 0030, 0034,
0039, 0044). One host, two trees: a pip tree with no unit (non-disruptive, applied at once) and
an npm tree whose unit has a ``restart`` pickup (disruptive, held to the deploy window).

Run A (window excluding now): the pip row is applied, the npm row is ``outside_window`` and its
manifests are untouched. Run B (window covering now): the npm row is applied, the unit is
restarted and healthy. Run C: nothing is left to do. Run D (kill switch set): exit 2 and no ssh
connection is made. Everything host-specific comes from the environment. The lab is always
restored (manifests, installed packages, ``npm ci``, backups, markers, a unit restart and a wait
for health 200) and asserted; restore errors are reported even when the body failed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from autohotfix._cli_run import _make_fetchers, _make_runner
from autohotfix.approve import bootstrap
from autohotfix.engine.run import RunCtx, exit_code, run_once
from autohotfix.state.store import Store
from autohotfix.target.runner import SshRunner
from tests.lab.test_change_lab import HEALTH_WAIT_S, _body_then_restore, _lab_host
from tests.test_minors import _full

_VARS = (
    "AHF_LAB_HOST",
    "AHF_LAB_KEY",
    "AHF_LAB_KNOWN_HOSTS",
    "AHF_LAB_OWNER",
    "AHF_LAB_SCHED_TREE",
    "AHF_LAB_NPM_TREE",
    "AHF_LAB_NPM_UNIT",
    "AHF_LAB_NPM_HEALTH",
)
pytestmark = [
    pytest.mark.skipif(not all(os.environ.get(v) for v in _VARS), reason="AHF_LAB_* not set"),
    pytest.mark.urllib,  # the run reads the real registries; conftest blocks urlopen otherwise
]

TZ = "UTC"
PIP_PKG = "idna"
NPM_PKG = "ms"


def _hhmm(dt: datetime) -> str:
    return f"{dt:%H:%M}"


def _windows(now: datetime, *, covering: bool) -> list[list[str]]:
    """A two-hour deploy window (UTC) that covers now, or one that starts 6 h from now."""
    start = now - timedelta(hours=1) if covering else now + timedelta(hours=6)
    return [[_hhmm(start), _hhmm(start + timedelta(hours=2))]]


def _config(root: Path, now: datetime, *, covering: bool) -> tuple[Path, Path, Path]:
    """A temp config dir, state DB and keys dir (a 0600 copy of the lab key) of its own."""
    root.mkdir()
    doc = _full()
    h = doc["hosts"][0]
    h.update(id="lab", addr=os.environ["AHF_LAB_HOST"], ssh_user="root", sudo=False)
    h.update(approved=True, paused_until=None, hypervisor=None, web=[])
    h["apt"] = {"enabled": False}  # this file proves the pip/npm run; apt is not its scope
    h["windows"] = {"deploy": _windows(now, covering=covering), "reboot": [], "tz": TZ}
    unit, npm = os.environ["AHF_LAB_NPM_UNIT"], os.environ["AHF_LAB_NPM_TREE"]
    h["units"] = [
        {
            "name": unit,
            "pickup": "restart",
            "precheck": f"node -e \"require('{npm}/node_modules/{NPM_PKG}')\"",
            "health": [{"url": os.environ["AHF_LAB_NPM_HEALTH"], "expect": 200}],
        }
    ]
    owner = os.environ["AHF_LAB_OWNER"]
    h["trees"] = [
        {
            "path": os.environ["AHF_LAB_SCHED_TREE"],
            "kind": "pip",
            "owner": owner,
            "units": [],
            "manifest": "requirements.txt",
            "enabled": True,
        },
        {
            "path": npm,
            "kind": "npm",
            "owner": owner,
            "units": [unit],
            "manifest": "package.json",
            "enabled": True,
        },
    ]
    doc["global"]["min_release_age_h"] = 24
    cfg, db, keys = root / "cfg", root / "state.db", root / "keys"
    store = Store(db)
    try:
        bootstrap(cfg, doc, "lab-test", store)
    finally:
        store.close()
    keys.mkdir(mode=0o700)
    shutil.copyfile(os.environ["AHF_LAB_KEY"], keys / "lab")
    (keys / "lab").chmod(0o600)
    return cfg, db, keys


class _Counting:
    """A runner factory that counts every ssh connection the run asks for."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, host, key, known_hosts):
        self.calls += 1
        return _make_runner(host, key, known_hosts)


def _run(cfg: Path, db: Path, keys: Path, factory=_make_runner):
    ctx = RunCtx(
        config_dir=cfg,
        state=db,
        keys_dir=keys,
        known_hosts=Path(os.environ["AHF_LAB_KNOWN_HOSTS"]),
        make_runner=factory,
        fetchers=_make_fetchers(),
        now=lambda: datetime.now(UTC),
        sleep=time.sleep,
        clock=time.monotonic,
    )
    report = run_once(ctx)
    return exit_code(report), report


def _rows(report) -> dict[str, object]:
    return {r.name: r for r in report.rows}


def _summary(db: Path) -> dict:
    """The newest run_summary ledger entry (what the run recorded)."""
    store = Store(db)
    try:
        return [r for r in store.ledger() if r.kind == "run_summary"][-1].payload
    finally:
        store.close()


def _change(report, name: str):
    found = [c for c in report.changes if c.name == name]
    assert len(found) == 1, report.changes
    return found[0]


def test_scheduled_run_gates_by_window_then_applies_and_kill_switch_stops(tmp_path):
    """decisions 0029, 0030, 0034, 0039: window gate, fair queue, kill switch, for real."""
    owner = os.environ["AHF_LAB_OWNER"]
    ptree, ntree = os.environ["AHF_LAB_SCHED_TREE"], os.environ["AHF_LAB_NPM_TREE"]
    unit, health = os.environ["AHF_LAB_NPM_UNIT"], os.environ["AHF_LAB_NPM_HEALTH"]
    req, pyx = f"{ptree}/requirements.txt", f"{ptree}/venv/bin/python"
    manifest, lock = f"{ntree}/package.json", f"{ntree}/package-lock.json"
    r = SshRunner(
        _lab_host(), Path(os.environ["AHF_LAB_KEY"]), Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
    )

    def read(path: str) -> bytes:
        res = r.run(["cat", "--", path], as_user=owner)
        assert res.rc == 0 and res.stdout, f"cannot read {path}: {res.stderr!r}"
        return res.stdout

    def pip_version() -> str:
        code = f"import importlib.metadata as m; print(m.version({PIP_PKG!r}))"
        res = r.run([pyx, "-I", "-c", code], as_user=owner)
        assert res.rc == 0 and res.stdout.strip(), res.stderr
        return res.stdout.decode().strip()

    def npm_version() -> str:
        expr = f"require({ntree + '/node_modules/' + NPM_PKG + '/package.json'!r}).version"
        res = r.run(["node", "-p", expr], as_user=owner)
        assert res.rc == 0 and res.stdout.strip(), res.stderr
        return res.stdout.decode().strip()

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

    def restore_all() -> list[str]:
        errors: list[str] = []
        restore("requirements", ["tee", "--", req], errors, input=orig_req)
        pipcmd = [pyx, "-I", "-m", "pip", "install", "--no-deps", "--only-binary=:all:"]
        pipcmd += ["--no-input", "--disable-pip-version-check", f"{PIP_PKG}=={orig_pip}"]
        restore("pip", pipcmd, errors, timeout=600)
        restore("manifest", ["tee", "--", manifest], errors, input=orig_manifest)
        restore("lock", ["tee", "--", lock], errors, input=orig_lock)
        ci = ["sh", "-c", 'cd "$1" && npm ci --no-audit --no-fund --ignore-scripts', "sh", ntree]
        restore("npm ci", ci, errors, timeout=900)
        for t in (ptree, ntree):
            sweep = 'cd /tmp && find "$1" -maxdepth 1 \\( -name "*.bak.*" -o -name ".autohotfix-marker-*" \\)'
            restore("sweep", ["sh", "-c", sweep + " -exec rm -f -- {} +", "sh", t], errors)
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
    orig_req, orig_manifest, orig_lock = read(req), read(manifest), read(lock)
    orig_pip, orig_npm = pip_version(), npm_version()
    assert orig_pip == "3.6" and orig_req.strip() == b"idna==3.6", (orig_pip, orig_req)
    assert health_code() == "200", "lab app is not healthy before the test"
    observed: dict[str, object] = {}

    def cases() -> None:
        now = datetime.now(UTC)
        # Run A: the deploy window excludes now. Only the non-disruptive pip row is applied.
        cfg, db, keys = _config(tmp_path / "a", now, covering=False)
        pid0 = main_pid()
        rc, rep = _run(cfg, db, keys)
        rows = _rows(rep)
        observed["A"] = {n: (x.status, x.installed, x.target) for n, x in rows.items()}
        assert rc == 0 and rep.outcome == "passed", (rc, rep.reason, rep.rows)
        pip_row, npm_row = rows[PIP_PKG], rows[NPM_PKG]
        assert pip_row.status == "apply_now", pip_row
        assert _change(rep, PIP_PKG).outcome == "passed" and _change(rep, PIP_PKG).all_checks_ran
        target = pip_row.target
        observed["pip_target"] = target
        assert target and target != orig_pip
        assert pip_version() == target
        assert f"{PIP_PKG}=={target}".encode() in read(req)
        assert npm_row.status == "outside_window", npm_row
        assert read(manifest) == orig_manifest and read(lock) == orig_lock
        assert npm_version() == orig_npm and main_pid() == pid0
        summ = _summary(db)
        assert summ["outcome"] == "passed" and len(summ["rows"]) == len(rep.rows), summ

        # Run B: the window covers now. The npm row is applied and the unit restarted.
        cfg, db, keys = _config(tmp_path / "b", now, covering=True)
        pid1 = main_pid()
        rc, rep = _run(cfg, db, keys)
        rows = _rows(rep)
        observed["B"] = {n: (x.status, x.installed, x.target) for n, x in rows.items()}
        assert rc == 0 and rep.outcome == "passed", (rc, rep.reason, rep.rows)
        npm_row = rows[NPM_PKG]
        assert npm_row.status == "apply_in_window", npm_row
        assert _change(rep, NPM_PKG).outcome == "passed" and _change(rep, NPM_PKG).all_checks_ran
        assert npm_row.target and npm_row.target != orig_npm
        assert npm_version() == npm_row.target
        assert main_pid() != pid1, "unit was not restarted"
        assert health_code() == "200"

        # Run C: nothing left to do.
        rc, rep = _run(cfg, db, keys)
        observed["C"] = [(x.name, x.status) for x in rep.rows]
        assert rc == 0 and rep.outcome == "passed", (rc, rep.reason, rep.rows)
        assert rep.changes == () and not any(x.status.startswith("apply") for x in rep.rows)

        # Run D: kill switch set. Exit 2, and no ssh connection is even made.
        kill = [sys.executable, "-m", "autohotfix", "kill", "set", "--state", str(db)]
        kill += ["--by", "lab-test", "--reason", "lab kill-switch check"]
        p = subprocess.run(kill, check=False, capture_output=True, text=True, timeout=120)
        assert p.returncode == 0, (p.returncode, p.stderr[-300:])
        counter = _Counting()
        rc, rep = _run(cfg, db, keys, counter)
        observed["D"] = [(x.name, x.status) for x in rep.rows]
        assert rc == 2 and rep.outcome == "did_not_run", (rc, rep.reason)
        assert counter.calls == 0, f"{counter.calls} ssh connection(s) with the kill switch set"
        assert all(x.status == "kill_switch" for x in rep.rows) and rep.rows

    _body_then_restore(cases, restore_all)
    assert pip_version() == orig_pip and npm_version() == orig_npm
    assert read(req) == orig_req
    assert read(manifest) == orig_manifest and read(lock) == orig_lock
    state = r.run(["systemctl", "is-active", unit])
    assert state.stdout.decode().strip() == "active", state.stdout
    assert health_code() == "200"
    for t in (ptree, ntree):
        left = r.run(["sh", "-c", 'ls -a "$1" | grep -E "bak|marker" || true', "sh", t])
        assert left.stdout.strip() == b"", left.stdout
    tmpd = r.run(
        ["sh", "-c", 'find /tmp -maxdepth 1 -name "tmp.*" -user "$1" || true', "sh", owner]
    )
    assert tmpd.stdout.strip() == b"", tmpd.stdout
    print("LAB-OBSERVED", json.dumps(observed, sort_keys=True))
