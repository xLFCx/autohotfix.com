# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Real apt upgrades, a rollback and a stale-library restart through `autohotfix run`, against
a disposable lab host (decisions 0028, 0029, 0030, 0035, 0036, 0037, 0023, 0020).

The lab host carries a local apt repo offering 1.1 of three invented packages, named in
``AHF_LAB_APT_PKGS`` in this order: a library with no unit (auto), a package shipping a service
unit (risky, 0036) and a package whose 1.1 postinst exits 1. ``AHF_LAB_STALE_UNIT`` maps the
library. One state DB is used throughout; the config moves by approved proposals.

- Run A (window excluding now): the library and the failing package are one batch; the
  postinst fails, the batch is rolled back to 1.0 (0028) and a needs-human result is open; the
  service package is ``outside_window``. The result is acked and the failing package excluded.
- Run B (window excluding now): the library batch passes; the worker is stale, ``outside_window``.
- Run C (window covering now): one disruptive change: the service package is installed, its unit
  active and healthy; the stale worker is ``queued`` (0030).
- Run D: the worker is restarted, with a new MainPID and no deleted mapping left (0037, 0020).
- Run E: nothing left to do.

The host's own Debian packages are never touched: apt ``exclude`` lists every installed package
except the three, the plan is read and checked BEFORE any run, and a full dpkg snapshot is
compared afterwards. The lab is always restored (all three at 1.0, units restarted, health 200,
the rollback copies removed) and asserted; restore errors are reported even when the body failed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from autohotfix._cli_run import _make_runner
from autohotfix.approve import approve, bootstrap
from autohotfix.apt.preview import apt_plan
from autohotfix.config.write import load_live
from autohotfix.engine.run import RunCtx, exit_code, run_once
from autohotfix.state.holds import open_holds
from autohotfix.state.needs_human import open_needs_human
from autohotfix.state.store import Store
from autohotfix.target.runner import SshRunner
from tests.lab.test_change_lab import (
    HEALTH_WAIT_S,
    _body_then_restore,
    _lab_host,
    copy_key_0600,
)
from tests.test_minors import _full

_VARS = (
    "AHF_LAB_HOST",
    "AHF_LAB_KEY",
    "AHF_LAB_KNOWN_HOSTS",
    "AHF_LAB_APT_PKGS",
    "AHF_LAB_STALE_UNIT",
    "AHF_LAB_SVC_HEALTH",
)
pytestmark = pytest.mark.skipif(
    not all(os.environ.get(v) for v in _VARS), reason="AHF_LAB_* not set"
)

TZ = "UTC"
HOST = "lab"
OLD, NEW = "1.0", "1.1"
SAVE_DIR = "/var/cache/autohotfix"
QUERY = "${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n"


def _windows(now: datetime, *, covering: bool) -> list[list[str]]:
    start = now - timedelta(hours=1) if covering else now + timedelta(hours=6)
    return [[f"{start:%H:%M}", f"{start + timedelta(hours=2):%H:%M}"]]


def _doc(now: datetime, exclude: list[str], svc: str, worker: str, lib_path: str) -> dict:
    doc = _full()
    h = doc["hosts"][0]
    h.update(id=HOST, addr=os.environ["AHF_LAB_HOST"], ssh_user="root", sudo=False)
    h.update(approved=True, paused_until=None, web=[], trees=[], reboot="never")
    h["hypervisor"] = {"kind": "proxmox", "cluster": "lab", "vmid": 101,
                       "node": "node1.example.lan", "guest_type": "lxc",
                       "pre_risky": "none"}  # fmt: skip
    doc["hypervisors"] = [{"id": "lab", "kind": "proxmox", "url": "https://pve1.example:8006",
                           "token_id": "autohotfix@pve!snap", "tls_fingerprint": "ab" * 32}]  # fmt: skip
    h["apt"] = {"enabled": True, "exclude": exclude, "origins_off": []}
    h["windows"] = {"deploy": _windows(now, covering=False), "reboot": [], "tz": TZ}
    load = f"import ctypes; ctypes.CDLL({lib_path!r})"
    h["units"] = [
        {
            "name": svc,
            "pickup": "restart",
            "precheck": "/usr/bin/python3 -c 'import http.server'",
            "health": [{"url": os.environ["AHF_LAB_SVC_HEALTH"], "expect": 200}],
        },
        {"name": worker, "pickup": "restart", "precheck": f'/usr/bin/python3 -c "{load}"'},
    ]
    return doc


def _propose(cfg: Path, db: Path, path: str, value) -> int:
    store = Store(db)
    try:
        base, _ = load_live(cfg)
        pid = store.add_proposal("lab-test", HOST, path, value, {})
        return approve(store, cfg, [pid], "lab-test", base)
    finally:
        store.close()


def _run(cfg: Path, db: Path, keys: Path, day: int):
    """One run, ``day`` days after the real clock: apt plans at most every 3 h (I4), and a
    whole-day shift keeps the deploy windows' time of day."""
    ctx = RunCtx(
        config_dir=cfg,
        state=db,
        keys_dir=keys,
        known_hosts=Path(os.environ["AHF_LAB_KNOWN_HOSTS"]),
        make_runner=_make_runner,
        fetchers={},
        now=lambda: datetime.now(UTC) + timedelta(days=day),
        sleep=time.sleep,
        clock=time.monotonic,
    )
    report = run_once(ctx)
    return exit_code(report), report


def _ours(report, names) -> dict[tuple[str, str], object]:
    return {(r.tree, r.name): r for r in report.rows if r.name in names}


def _see(report) -> dict:
    return {
        "outcome": report.outcome,
        "reason": report.reason[:300],
        "rows": [(r.tree, r.name, r.status, r.installed, r.target, r.why[:160])
                 for r in report.rows if r.status != "refused" or r.name.startswith("example")],
        "refused": sum(1 for r in report.rows if r.status == "refused"),
        "changes": [(c.tree, c.name, c.outcome, c.all_checks_ran) for c in report.changes],
    }  # fmt: skip


def _ledger(db: Path, kind: str) -> list[dict]:
    store = Store(db)
    try:
        return [r.payload for r in store.ledger() if r.kind == kind]
    finally:
        store.close()


def test_apt_batch_rollback_risky_window_and_stale_restart(tmp_path):
    lib, svc_pkg, fail = os.environ["AHF_LAB_APT_PKGS"].split(",")
    pkgs = (lib, svc_pkg, fail)
    worker = os.environ["AHF_LAB_STALE_UNIT"]
    svc = f"{svc_pkg}.service"
    health = os.environ["AHF_LAB_SVC_HEALTH"]
    lib_path = f"/usr/lib/{lib}/libexample.so"
    r = SshRunner(
        _lab_host(), Path(os.environ["AHF_LAB_KEY"]), Path(os.environ["AHF_LAB_KNOWN_HOSTS"])
    )

    def sh(argv: list[str], timeout: float = 120.0) -> str:
        res = r.run(argv, timeout=timeout)
        assert res.rc == 0, (argv, res.rc, res.stderr[-300:])
        return res.stdout.decode()

    def dpkg_all() -> dict[str, str]:
        out = {}
        for line in sh(["dpkg-query", "-W", "-f", QUERY]).splitlines():
            name, ver, status = line.split("\t")
            if status.strip()[1:2] != "n":
                out[name] = f"{ver} {status.strip()}"
        assert out, "empty dpkg listing"
        return out

    def ours() -> dict[str, str]:
        return {p: dpkg_all().get(p, "missing") for p in pkgs}

    def main_pid(unit: str) -> str:
        pid = sh(["systemctl", "show", "-p", "MainPID", "--value", "--", unit]).strip()
        assert pid.isdigit() and pid != "0", (unit, pid)
        return pid

    def running_pids() -> dict[str, str]:
        """MainPID of every running service: nothing else may be restarted."""
        listing = ["systemctl", "list-units", "--type=service", "--state=running"]
        units = [ln.split()[0] for ln in sh([*listing, "--no-legend", "--plain"]).splitlines()]
        return {u: sh(["systemctl", "show", "-p", "MainPID", "--value", "--", u]).strip()
                for u in units}  # fmt: skip

    def stale_maps(unit: str) -> str:
        pid = main_pid(unit)
        maps = sh(["cat", "--", f"/proc/{pid}/maps"])
        assert lib_path in maps, f"{unit} does not map {lib_path}: positive control failed"
        return "\n".join(ln for ln in maps.splitlines() if ln.endswith(" (deleted)"))

    def health_body() -> tuple[str, str]:
        cmd = ["curl", "-s", "-w", "\n%{http_code}", "--max-time", "10", health]
        out = r.run(cmd).stdout.decode()
        body, _, code = out.rpartition("\n")
        return code.strip(), body

    def wait_health() -> str:
        code = ""
        for _ in range(HEALTH_WAIT_S):
            try:
                code = health_body()[0]
            except Exception as e:  # noqa: BLE001
                code = f"{type(e).__name__}: {e}"
            if code == "200":
                break
            time.sleep(1)
        return code

    # Every original read is checked BEFORE anything is changed.
    before_all = dpkg_all()
    assert {p: before_all.get(p) for p in pkgs} == {p: f"{OLD} ii" for p in pkgs}, before_all
    others0 = {k: v for k, v in before_all.items() if k not in pkgs}
    save_dir_existed = r.run(["test", "-e", SAVE_DIR]).rc == 0
    assert not save_dir_existed, f"{SAVE_DIR} exists before the test: lab is not clean"
    assert stale_maps(worker) == "", "worker already maps a deleted file"
    assert health_body()[0] == "200", "examplesvc is not healthy before the test"
    pids0 = running_pids()
    exclude = sorted({k.partition(":")[0] for k in others0})
    observed: dict[str, object] = {}

    def restore_all() -> list[str]:
        errors: list[str] = []

        def do(label: str, argv: list[str], timeout: float = 600.0) -> None:
            try:
                res = r.run(argv, timeout=timeout)
                if res.rc != 0:
                    errors.append(f"{label}: rc {res.rc} {res.stderr[-300:]!r}")
            except Exception as e:  # noqa: BLE001 - keep restoring the rest
                errors.append(f"{label}: {type(e).__name__}: {e}")

        env = ["env", "DEBIAN_FRONTEND=noninteractive"]
        inst = ["apt-get", "install", "-q", "-y", "--allow-downgrades", "--no-remove",
                "--no-install-recommends", "-o", "Dpkg::Options::=--force-confold", "--"]  # fmt: skip
        do("apt 1.0", env + inst + [f"{p}={OLD}" for p in pkgs])
        do("restart", ["systemctl", "restart", "--", worker, svc], 120)
        if not save_dir_existed:
            do("save dir", ["rm", "-rf", "--", SAVE_DIR])
        if (code := wait_health()) != "200":
            errors.append(f"health after restart: {code!r} after {HEALTH_WAIT_S}s")
        return errors

    def cases() -> None:
        cfg, db, keys = tmp_path / "cfg", tmp_path / "state.db", tmp_path / "keys"
        store = Store(db)
        try:
            bootstrap(cfg, _doc(datetime.now(UTC), exclude, svc, worker, lib_path), "lab", store)
        finally:
            store.close()
        keys.mkdir(mode=0o700)
        copy_key_0600(os.environ["AHF_LAB_KEY"], keys / f"host-{HOST}.key")

        # The guard: the plan the run will compute offers ONLY the example packages.
        plan = apt_plan(r, next(h for h in load_live(cfg)[1].hosts if h.id == HOST))
        eligible = {a.up.name: a.status for a in plan.rows if a.status in ("auto", "risky")}
        observed["plan"] = {"eligible": eligible, "statuses": sorted({a.status for a in plan.rows})}
        if eligible != {lib: "auto", fail: "auto", svc_pkg: "risky"}:
            pytest.fail(
                f"ABORT before any run: the plan offers more than the example packages: {eligible}"
            )
        assert all(a.status == "excluded" for a in plan.rows if a.up.name not in pkgs), plan

        # Run A: library + failing package in one batch -> failed, rolled back to 1.0.
        svc_pid = main_pid(svc)
        rc, rep = _run(cfg, db, keys, 0)
        observed["A"] = _see(rep)
        rows = _ours(rep, (lib, fail, svc_pkg, worker))
        assert rc == 1 and rep.outcome == "failed", (rc, rep.reason)
        assert rows[("apt", lib)].status == "apply_now", rows
        assert rows[("apt", fail)].status == "apply_now", rows
        assert rows[("apt", svc_pkg)].status == "outside_window", rows
        assert ("stale", worker) not in rows, rows
        (ch,) = rep.changes
        # all_checks_ran is False here: the apply's version check reads the half-configured
        # package as "could not read" (plan 6 task 4 deferred minor); the rollback is proven.
        assert (ch.tree, ch.outcome) == ("apt", "failed"), ch
        assert set(ch.name.split()) == {lib, fail}, ch
        assert ours() == {p: f"{OLD} ii" for p in pkgs}, "rollback did not restore 1.0"
        assert sh(["dpkg", "--audit"]).strip() == ""
        assert main_pid(svc) == svc_pid
        a_row = _ledger(db, "change_apt")[-1]
        observed["A_change"] = {k: a_row[k] for k in ("outcome", "rollback", "host_hold")}
        observed["A_rollback_steps"] = a_row["rollback_steps"]
        assert (a_row["rollback"], a_row["host_hold"]) == ("ok", False), a_row
        store = Store(db)
        try:
            nh = [n for n in open_needs_human(store) if n.host == HOST]
            held = open_holds(store)
        finally:
            store.close()
        assert [(n.tree, n.tag) for n in nh] == [("apt", ch.tag)], nh
        assert HOST not in held, f"a proven rollback holds nothing (0026): {held}"
        ack = [sys.executable, "-m", "autohotfix", "needs-human", "ack", "--state", str(db),
               "--host", HOST, "--tag", ch.tag, "--by", "lab-test",
               "--reason", "lab: rollback verified"]  # fmt: skip
        p = subprocess.run(ack, check=False, capture_output=True, text=True, timeout=120)
        assert p.returncode == 0, (p.returncode, p.stderr[-300:])
        _propose(cfg, db, f"hosts[{HOST}].apt.exclude", [*exclude, fail])

        # Run B: the library alone passes; the worker is stale, outside the window.
        wpid = main_pid(worker)
        rc, rep = _run(cfg, db, keys, 1)
        observed["B"] = _see(rep)
        rows = _ours(rep, (lib, fail, svc_pkg, worker))
        assert rc == 0 and rep.outcome == "passed", (rc, rep.reason)
        assert rows[("apt", lib)].status == "apply_now", rows
        assert rows[("apt", fail)].status == "refused", rows
        assert rows[("apt", svc_pkg)].status == "outside_window", rows
        assert rows[("stale", worker)].status == "outside_window", rows
        assert lib_path in rows[("stale", worker)].why, rows
        assert [(c.tree, c.name, c.outcome, c.all_checks_ran) for c in rep.changes] == [
            ("apt", lib, "passed", True)
        ]
        assert ours() == {lib: f"{NEW} ii", svc_pkg: f"{OLD} ii", fail: f"{OLD} ii"}
        assert main_pid(worker) == wpid and lib_path in stale_maps(worker)

        # Run C: window covers now; one disruptive change: the service package.
        now = datetime.now(UTC)
        _propose(cfg, db, f"hosts[{HOST}].windows.deploy", _windows(now, covering=True))
        rc, rep = _run(cfg, db, keys, 2)
        observed["C"] = _see(rep)
        rows = _ours(rep, (lib, fail, svc_pkg, worker))
        assert rc == 0 and rep.outcome == "passed", (rc, rep.reason)
        assert rows[("apt", svc_pkg)].status == "apply_in_window", rows
        assert rows[("stale", worker)].status == "queued", rows
        assert [(c.tree, c.name, c.outcome, c.all_checks_ran) for c in rep.changes] == [
            ("apt", svc_pkg, "passed", True)
        ]
        assert ours()[svc_pkg] == f"{NEW} ii"
        assert sh(["systemctl", "is-active", "--", svc]).strip() == "active"
        code, body = health_body()
        assert code == "200" or wait_health() == "200", (code, body)
        assert main_pid(worker) == wpid

        # Run D: the stale worker is restarted; no deleted mapping is left.
        rc, rep = _run(cfg, db, keys, 3)
        observed["D"] = _see(rep)
        rows = _ours(rep, (lib, fail, svc_pkg, worker))
        assert rc == 0 and rep.outcome == "passed", (rc, rep.reason)
        assert rows[("stale", worker)].status == "apply_in_window", rows
        assert [(c.tree, c.name, c.outcome, c.all_checks_ran) for c in rep.changes] == [
            ("stale", worker, "passed", True)
        ]
        assert main_pid(worker) != wpid, "worker was not restarted"
        assert stale_maps(worker) == ""

        # Run E: nothing left to do.
        rc, rep = _run(cfg, db, keys, 4)
        observed["E"] = _see(rep)
        rows = _ours(rep, (lib, fail, svc_pkg, worker))
        assert rc == 0 and rep.outcome == "passed", (rc, rep.reason)
        assert rep.changes == ()
        assert {k: v.status for k, v in rows.items()} == {("apt", fail): "refused"}, rows
        assert not any(x.status.startswith("apply") for x in rep.rows), rep.rows

        # Nothing outside the example packages and units moved.
        assert {k: v for k, v in dpkg_all().items() if k not in pkgs} == others0
        pids1 = running_pids()
        moved = {u: (p, pids1.get(u)) for u, p in pids0.items() if u not in (svc, worker)}
        assert all(a == b for a, b in moved.values()), moved

    _body_then_restore(cases, restore_all)
    print("LAB-OBSERVED", json.dumps(observed, sort_keys=True, default=str))
    assert dpkg_all() == before_all, "package set differs from the start"
    assert sh(["dpkg", "--audit"]).strip() == ""
    assert stale_maps(worker) == ""
    assert r.run(["test", "-e", SAVE_DIR]).rc == 1, f"{SAVE_DIR} left behind"
    assert health_body()[0] == "200"
    for u in (svc, worker):
        assert sh(["systemctl", "is-active", "--", u]).strip() == "active", u
