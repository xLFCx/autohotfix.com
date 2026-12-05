# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Onboarding end to end with fakes only: init -> import -> inventory -> watch -> observe ->
windows -> sign-off -> run (decisions 0052-0058, 0060).

The plan 8 flow (tests/test_onboard_e2e.py) stopped at the runner boundary and signed the host
off by a hand-written config version. Here the unit's precheck is added with `proposals add`
(0060 r2 as amended), the host is run while under watch (a low-risk change
only), observed for 48 hours (576 five-minute slots through `observe sample`), given the windows
`observe propose` chose, signed off with `proposals add` + `proposals approve`, and run again.
No network, no sleep, no wall clock: every run and sample takes an injected instant.
"""

from __future__ import annotations

import io
import itertools
import json
import sys
from datetime import UTC, datetime, timedelta

from autohotfix import (
    _cli_discover,
    _cli_import,
    _cli_inventory,
    _cli_observe,
    _cli_run,
    approve,
    cli,
)
from autohotfix.config.write import load_live
from autohotfix.importer import write as importer_write
from autohotfix.inventory import trees
from autohotfix.state import discovered as state_discovered
from autohotfix.state import inventory as inv_docs
from autohotfix.state import observe as state_observe
from autohotfix.state import store as state_store
from autohotfix.state.store import Store
from autohotfix.target.runner import Result
from tests.engine.test_run import Env, FakeLane, _body, _doc
from tests.engine.test_run_apt import FakeApt, _auto, _risky
from tests.inventory.test_run import HostFake, host_answers
from tests.observe.test_sample import Fake, ok, outputs
from tests.test_cli_discover import FakeSock, connect_adapter
from tests.test_cli_import import SECRET, USER, LocalFake, Session, _hk
from tests.test_onboard_e2e import ADDR, _scan_lr

T0 = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)  # the observation starts here
ONBOARD = T0 - timedelta(days=2)  # init, import and inventory happen here
SLOTS = 48 * 12
APP, TOOLS = "/srv/app", "/srv/tools"  # APP has a unit (app-web.service); TOOLS has none
OLD = "2026-01-01T00:00:00+00:00"


def _answers() -> dict:
    """The plan 8 fixture host plus a third tree: a pip venv in /srv/tools no unit imports."""
    a = host_answers()
    files = b"\0".join([b"/srv/app/venv/pyvenv.cfg", b"/srv/app/requirements.txt",
                        b"/srv/site/package.json", b"/srv/site/package-lock.json",
                        b"/srv/tools/venv/pyvenv.cfg", b"/srv/tools/requirements.txt"]) + b"\0"  # fmt: skip
    a[tuple(trees.FIND)] = Result(0, files, b"")
    (stat,) = [k for k in a if k[:3] == ("stat", "-c", "%U")]
    del a[stat]
    a[(*stat[:4], "/srv/app/requirements.txt", "/srv/site/package.json", "/srv/tools/requirements.txt")] = ok(
        "app-owner\nsite-owner\ntools-owner\n"
    )  # fmt: skip
    a[("crontab", "-l", "-u", "tools-owner")] = ok("")
    return a


def _traffic(at: datetime, size: int) -> dict:
    """Busy by day, quiet 02:00-06:59 UTC: load, and 30 requests per slot against 1."""
    quiet = 2 <= at.hour <= 6
    out = outputs(f"11 {size} {1 if quiet else 30} access.log\n", at)
    out[("cat", "/proc/loadavg")] = ok(
        "0.10 0.10 0.10 1/300 1\n" if quiet else "0.80 0.50 0.40 2/300 1\n"
    )
    return out


def _ledger(state) -> list:
    s = Store(state)
    try:
        return list(s.ledger())
    finally:
        s.close()


def _inject_clock(monkeypatch, clock: dict) -> None:
    """Every wall-clock source of the flow reads the test's clock: the CLI `_now`s, the
    ledger/proposal `at` stamps, the inventory, discovery and import stamps. A stamp is the
    clock plus a running microsecond, so stamps stay strictly ordered between clock moves."""
    tick = itertools.count()

    def wall() -> datetime:
        return clock["now"] + timedelta(microseconds=next(tick))

    def iso() -> str:
        return wall().isoformat(timespec="microseconds")

    class Wall(datetime):
        @classmethod
        def now(cls, tz=None):
            return wall().astimezone(tz) if tz is not None else wall().replace(tzinfo=None)

    for mod in (state_store, approve, state_observe, importer_write):
        monkeypatch.setattr(mod, "utc_now_iso", iso)
    for mod in (inv_docs, state_discovered):
        monkeypatch.setattr(mod, "datetime", Wall)
    for mod in (cli, _cli_observe, _cli_run):
        monkeypatch.setattr(mod, "_now", wall)


def test_init_import_inventory_observe_watch_signoff(tmp_path, monkeypatch, capsys):
    clock = {"now": ONBOARD}
    _inject_clock(monkeypatch, clock)
    state, cfg, keys, kh = (tmp_path / n for n in ("state.db", "cfg", "keys", "known_hosts"))
    base = ["--state", str(state), "--config-dir", str(cfg)]

    # 1. init --config-dir pairs the DB and the directory
    assert cli.main(["init", "--state", str(state), "--config-dir", str(cfg), "--by", "alice"]) == 0
    capsys.readouterr()

    # 2. import one host: v1, unsigned, watch on
    (tmp_path / f"t-{ADDR}").mkdir()
    monkeypatch.setattr(_cli_discover, "_make_localrunner", _scan_lr)
    monkeypatch.setattr(_cli_discover, "_make_connect", lambda: connect_adapter(
        lambda a, p, t: FakeSock(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")))  # fmt: skip
    assert cli.main(["discover", "--state", str(state), "--cidr", f"{ADDR}/32", "--json"]) == 0
    capsys.readouterr()
    monkeypatch.setattr(_cli_import, "_make_localrunner", lambda: LocalFake())
    monkeypatch.setattr(_cli_import, "_make_session",
                        lambda lr, addr, user, cred, k: Session(tmp_path / f"t-{addr}", addr))  # fmt: skip
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(f"{SECRET}\n".encode())))
    assert cli.main(["import", *base, "--keys-dir", str(keys), "--known-hosts", str(kh),
                     "--tz", "UTC", "--user", USER, "--by", "alice", "--host-key", _hk(ADDR),
                     "--password-stdin", ADDR]) == 0  # fmt: skip
    hid, _, _, where = capsys.readouterr().out.split()
    assert where == "(v1)"
    v, c = load_live(cfg)
    (h,) = c.hosts
    assert (v, h.id, h.approved, h.low_risk_during_watch) == (1, hid, False, False)
    assert h.windows.deploy == (("01:00", "05:00"),) and h.trees == ()

    # 3. inventory: three trees (a unitless pip tree, a pip tree with a unit, an npm tree)
    monkeypatch.setattr(
        _cli_inventory, "_make_runner", lambda host, key, known: HostFake(_answers())
    )
    assert cli.main(["inventory", *base, "--keys-dir", str(keys), "--known-hosts", str(kh),
                     "--secrets-dir", str(tmp_path), "--json"]) == 0  # fmt: skip
    (inv,) = json.loads(capsys.readouterr().out)
    assert inv["outcome"] == "passed" and inv["proposals"]
    assert cli.main(["proposals", "list", "--state", str(state), "--json"]) == 0
    ids = [str(p["id"]) for p in json.loads(capsys.readouterr().out)]
    assert (
        cli.main(["proposals", "approve", *base, "--base-version", "1", "--by", "alice", *ids]) == 0
    )
    capsys.readouterr()
    v, c = load_live(cfg)
    (h,) = c.hosts
    units = {t.path: t.units for t in h.trees}
    assert v == 2 and not h.approved and units[TOOLS] == () and units[APP] == ("app-web.service",)
    s = Store(state)
    try:
        taken, doc = inv_docs.latest_with_time(s, hid)
    finally:
        s.close()
    assert doc["importers"][TOOLS] == [] and doc["importers"][APP] == ["app-web.service"]

    # the operator adds the unit's precheck with `proposals add` + approve (0016, 0060 r2),
    # and turns the watch on (off by default since launch review B7)
    pre = "/srv/app/venv/bin/python -c 'import app'"
    assert cli.main(["proposals", "add", *base, "--by", "alice", "--path",
                     f"hosts[{hid}].units[app-web.service].precheck", "--value",
                     json.dumps(pre)]) == 0  # fmt: skip
    (pid,) = [ln.split()[1] for ln in capsys.readouterr().out.splitlines()[:1]]
    assert cli.main(["proposals", "add", *base, "--by", "alice", "--path",
                     f"hosts[{hid}].low_risk_during_watch", "--value", "true"]) == 0  # fmt: skip
    (wid,) = [ln.split()[1] for ln in capsys.readouterr().out.splitlines()[:1]]
    assert cli.main(["proposals", "approve", *base, "--base-version", "2", "--by", "alice",
                     pid, wid]) == 0  # fmt: skip
    capsys.readouterr()
    assert load_live(cfg)[0] == 3
    (unit,) = [u for u in load_live(cfg)[1].hosts[0].units if u.name == "app-web.service"]
    assert unit.precheck == pre
    assert not load_live(cfg)[1].hosts[0].approved

    # 4. run while under watch: only the unitless tree's update (and the any-hour apt batch) runs
    (tmp_path / "fakes").mkdir()
    fns = Env(tmp_path / "fakes", _doc())
    fns.lane = FakeLane({(hid, TOOLS): {"toolpkg": "1.0.0"}, (hid, APP): {"apppkg": "1.0.0"}})
    for n in ("toolpkg", "apppkg"):
        fns.fetcher.bodies[n] = _body({"1.0.0": OLD, "1.1.0": OLD})
    apt = FakeApt([_auto("examplelib"), _risky("examplesvc")])
    assert ONBOARD <= taken < T0 - timedelta(days=1)  # the injected clock, not the wall
    clock["now"] = (taken + timedelta(days=1)).replace(hour=12, minute=0, second=0, microsecond=0)
    real = _cli_run._ctx

    def ctx(a):
        from dataclasses import replace

        e = fns.ctx()
        return replace(real(a), make_runner=fns._runner, fetchers=e.fetchers, now=lambda: clock["now"],
                       lanes={"pip": fns.lane, "npm": FakeLane({})}, change=fns._change,
                       probe=e.probe, apt=apt.fns(), stale=e.stale, reboot=e.reboot,
                       prune=e.prune, lock_timeout_s=0.0,
                       osv_fetcher=None)  # fmt: skip

    monkeypatch.setattr(_cli_run, "_ctx", ctx)
    runv = ["run", *base, "--keys-dir", str(keys), "--known-hosts", str(kh)]
    assert cli.main(runv) == 0
    out = json.loads(capsys.readouterr().out)
    rows = {(r["tree"], r["name"]): r["status"] for r in out["rows"]}
    assert rows == {(TOOLS, "toolpkg"): "apply_now", (APP, "apppkg"): "watch",
                    ("apt", "examplelib"): "apply_now", ("apt", "examplesvc"): "watch"}, rows  # fmt: skip
    assert [(c[1], c[2]) for c in fns.changes] == [(TOOLS, "toolpkg")]
    assert [n for n, _ in apt.applied] == [("examplelib",)]
    assert out["outcome"] == "passed" and {c["outcome"] for c in out["changes"]} == {"passed"}
    why = {(r["tree"], r["name"]): r["why"] for r in out["rows"] if r["status"] == "watch"}
    assert set(why) == {(APP, "apppkg"), ("apt", "examplesvc")}
    assert all("waits for sign-off" in w and "(decision 0058)" in w for w in why.values()), why
    assert "importing unit" in why[(APP, "apppkg")]
    assert "restarts or needs a net" in why[("apt", "examplesvc")]

    # 5. 48 h of `observe sample`: 576 slots of a fake traffic shape (quiet 02:00-06:59 UTC)
    clock["now"] = T0
    assert (
        cli.main(["observe", "start", *base, "--host", hid, "--hours", "48", "--by", "alice"]) == 0
    )
    shaped = Fake()
    monkeypatch.setattr(_cli_observe, "_make_runner", lambda host, key, known: shaped)
    smp = ["observe", "sample", *base, "--keys-dir", str(keys), "--known-hosts", str(kh)]
    size = 1000
    for i in range(SLOTS):
        at = T0 + timedelta(minutes=5 * i)
        size += 100
        clock["now"], shaped.out = at, _traffic(at, size)
        assert cli.main(smp) == 0, i
    capsys.readouterr()
    clock["now"] = T0 + timedelta(hours=48)
    assert cli.main(["observe", "status", *base, "--host", hid, "--json"]) == 0
    (st,) = json.loads(capsys.readouterr().out)
    assert (st["got"], st["expected"], st["complete"]) == (SLOTS, SLOTS, True), st

    # 6. observe propose -> a windows proposal from the quiet block, then approve it
    assert cli.main(["observe", "propose", *base]) == 0
    assert "proposed" in capsys.readouterr().out
    s = Store(state)
    try:
        (p,) = [p for p in s.open_proposals() if p.source == "observe"]
    finally:
        s.close()
    assert p.path == f"hosts[{hid}].windows" and p.value["deploy"] == [["02:30", "06:30"]]
    assert (
        cli.main(["proposals", "approve", *base, "--base-version", "3", "--by", "alice", str(p.id)])
        == 0
    )
    capsys.readouterr()
    v, c = load_live(cfg)
    (h,) = c.hosts
    assert v == 4 and h.windows.deploy == (("02:30", "06:30"),) and not h.approved

    # 7. sign-off: `proposals add` + `proposals approve` replaces the hand version
    assert cli.main(["proposals", "add", *base, "--by", "alice", "--path", f"hosts[{hid}].approved",
                     "--value", "true", "--reason", "watched 48 h, windows approved"]) == 0  # fmt: skip
    pid = int(capsys.readouterr().out.split()[1])
    assert (
        cli.main(["proposals", "approve", *base, "--base-version", "4", "--by", "alice", str(pid)])
        == 0
    )
    capsys.readouterr()
    v, c = load_live(cfg)
    (h,) = c.hosts
    assert v == 5 and h.approved

    # 8. signed off: the imported window (01:00-05:00) is replaced by the proposed one
    # (02:30-06:30). 01:30 is in the old window only: the unit tree's update must not run.
    fns.changes.clear()
    day = (T0 + timedelta(days=3)).replace(minute=0)
    clock["now"] = day.replace(hour=1, minute=30)
    assert cli.main(runv) == 0
    out = json.loads(capsys.readouterr().out)
    rows = {(r["tree"], r["name"]): r["status"] for r in out["rows"]}
    assert out["outcome"] == "passed", out
    assert rows[(APP, "apppkg")] not in ("apply_now", "apply_in_window", "watch"), rows
    assert (APP, "apppkg") not in {(c[1], c[2]) for c in fns.changes}

    # 05:30 is in the proposed window only: the unit tree's update is admitted and applied.
    fns.changes.clear()
    clock["now"] = day.replace(hour=5, minute=30)
    assert cli.main(runv) == 0
    out = json.loads(capsys.readouterr().out)
    rows = {(r["tree"], r["name"]): r["status"] for r in out["rows"]}
    assert out["outcome"] == "passed", out
    assert rows[(APP, "apppkg")] == "apply_in_window", rows
    assert rows[(TOOLS, "toolpkg")] == "apply_now", rows
    assert (APP, "apppkg") in {(c[1], c[2]) for c in fns.changes}
    # signed off: a risky apt row needs a net (needs_you), it is no longer `watch`
    assert rows[("apt", "examplesvc")] == "needs_you"
    kinds = [r.kind for r in _ledger(state)]
    assert kinds.count("observe_started") == 1 and kinds.count("observe_propose") == 1
    assert kinds.count("config_approved") == 4  # inventory, precheck, windows, sign-off
    assert kinds.count("run_summary") == 3
    assert kinds.count("change_pip") == 4  # tools (watch run), tools (01:30), tools + app (05:30)
    assert kinds.index("state_init") < kinds.index("host_imported") < kinds.index("inventory_run")
    assert (
        kinds.index("inventory_run")
        < kinds.index("observe_started")
        < kinds.index("observe_propose")
    )
    # no wall-clock stamp leaked into the ledger: every `at` is the injected clock's
    ats = [datetime.fromisoformat(r.at) for r in _ledger(state)]
    assert all(ONBOARD <= a < T0 + timedelta(days=4) for a in ats), (min(ats), max(ats))
