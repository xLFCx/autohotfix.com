# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Watch mode in `run_once` (engine/_run_watch.py, decision 0058): a host imported but not
signed off gets only the changes that need no pickup. The fakes of tests/engine/test_run.py,
test_run_apt.py and test_run_stale.py and a real Store in tmp; the inventory documents are
written straight into the store with the time each test needs. Nothing contacts a host."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta

import pytest

from autohotfix.engine import _run_watch
from autohotfix.engine.run import exit_code
from autohotfix.reboot.facts import BootFacts
from autohotfix.reboot.fns import RebootFns
from autohotfix.state.controls import KILL_SET, PAUSE
from autohotfix.state.holds import HOLD
from tests.engine.test_run import APP, NOW, SVC, Env, _doc, _host, _simple
from tests.engine.test_run_apt import FakeApt, _auto, _risky
from tests.engine.test_run_stale import WORKER, Fake, _scan, _stale_doc

HV = {"kind": "proxmox", "cluster": "lab", "vmid": 101, "node": "pve1", "guest_type": "qemu"}


def _why(reason):
    return f"waits for sign-off: {reason} (decision 0058)"


def _watch_host(doc, toggle=True):
    for h in doc["hosts"]:
        h["approved"] = False
        h["low_risk_during_watch"] = toggle
    return doc


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc=None, toggle=True):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        return Env(d, _watch_host(doc or _doc(), toggle))

    return make


def _inv(env, importers, age=timedelta(days=1), host="web1"):
    """One inventory document taken `age` before NOW; `importers` None = the trees or the
    services section failed (inventory stores no importers then)."""
    doc = {"host": host, "outcome": "passed", "sections": {}}
    if importers is not None:
        doc["importers"] = importers
    s = env.store()
    try:
        with s.transaction() as c:
            c.execute("INSERT INTO inventory (host_id, taken_at, doc) VALUES (?, ?, ?)",
                      (host, (NOW - age).isoformat(), json.dumps(doc)))  # fmt: skip
    finally:
        s.close()


def _pip(rep):
    return [(r.tree, r.name, r.status, r.why) for r in rep.rows if r.tree not in ("apt",)]


# ---- selection ----


def test_selected_and_under_watch():
    """decision 0058 r1: under watch = not approved and the toggle on; selected = approved or
    under watch."""
    env_host = _watch_host(_doc())["hosts"][0]
    from autohotfix.config._validate import _host as build

    h = build(env_host, "$.hosts[0]")
    assert _run_watch.under_watch(h) and _run_watch.selected(h)
    off = replace(h, low_risk_during_watch=False)
    assert not _run_watch.under_watch(off) and not _run_watch.selected(off)
    ok = replace(h, approved=True)
    assert not _run_watch.under_watch(ok) and _run_watch.selected(ok)


def test_toggle_off_unapproved_skipped(mk):
    """decision 0058 r1: approved false and the toggle off: the host is not contacted."""
    env = mk(toggle=False)
    _simple(env)
    _inv(env, {APP: []})
    rep = env.run()
    assert env.made == [] and rep.rows == () and env.changes == []
    assert rep.outcome == "passed"


# ---- pip/npm (rule 2) ----


def test_watch_unitless_tree_with_agreeing_inventory_applies(mk):
    """decision 0058 r2: a tree with no units, enabled, and a fresh inventory listing it with
    no importer is applied like on an approved host."""
    env = mk()
    _simple(env)
    _inv(env, {APP: []})
    rep = env.run()
    assert [(r.name, r.status) for r in rep.rows] == [("examplepkg", "apply_now")]
    assert [c[:4] for c in env.changes] == [("web1", APP, "examplepkg", "1.1.0")]
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_watch_tree_with_inventory_importer_waits(mk):
    """decision 0058 r2/r5: config units empty but the inventory saw an importing unit."""
    env = mk()
    _simple(env)
    _inv(env, {APP: ["app.service"]})
    rep = env.run()
    assert _pip(rep) == [(APP, "examplepkg", "watch", _why("tree has an importing unit"))]
    assert env.changes == []


def test_watch_tree_with_config_units_waits(mk):
    """decision 0058 r2: the tree's config units are not empty: it waits, whatever the
    inventory says (and it is never probed for a pickup)."""
    env = mk(_doc([_host("web1", "192.0.2.10", [SVC])]))
    _simple(env, tree=SVC)
    _inv(env, {SVC: []})
    rep = env.run()
    assert _pip(rep) == [(SVC, "examplepkg", "watch", _why("tree has an importing unit"))]
    assert env.changes == []


def test_watch_without_inventory_waits(mk):
    """decision 0058 r2: no inventory document at all."""
    env = mk()
    _simple(env)
    rep = env.run()
    assert _pip(rep) == [(APP, "examplepkg", "watch", _why("no recent inventory"))]
    assert env.changes == [] and rep.outcome == "passed"


def test_watch_old_inventory_waits(mk):
    """decision 0058 r2: the newest document is 8 days old (more than 7); 7 days exactly is
    still recent."""
    env = mk()
    _simple(env)
    _inv(env, {APP: []}, age=timedelta(days=8))
    rep = env.run()
    assert _pip(rep) == [(APP, "examplepkg", "watch", _why("no recent inventory"))]
    env2 = mk()
    _simple(env2)
    _inv(env2, {APP: []}, age=timedelta(days=7))
    assert [r.status for r in env2.run().rows] == ["apply_now"]


def test_watch_newest_inventory_counts_not_an_older_one(mk):
    """decision 0058 r2: only the newest document is read: an older agreeing one does not
    rescue a newer one that saw an importer."""
    env = mk()
    _simple(env)
    _inv(env, {APP: []}, age=timedelta(days=2))
    _inv(env, {APP: ["app.service"]}, age=timedelta(days=1))
    assert [r.status for r in env.run().rows] == ["watch"]


def test_watch_tree_absent_from_inventory_waits(mk):
    """decision 0058 r2: the inventory must positively show the tree with no unit; a tree it
    did not find at all waits."""
    env = mk()
    _simple(env)
    _inv(env, {"/srv/elsewhere": []})
    rep = env.run()
    assert _pip(rep) == [(APP, "examplepkg", "watch", _why("no recent inventory"))]


def test_watch_inventory_section_failed_waits(mk):
    """decision 0058 r2: trees or services did not pass, so the document has no importers."""
    env = mk()
    _simple(env)
    _inv(env, None)
    rep = env.run()
    why = _why("inventory could not read trees or services")
    assert _pip(rep) == [(APP, "examplepkg", "watch", why)]
    assert env.changes == []


def test_watch_row_is_not_did_not_run(mk):
    """decisions 0058 r6, 0021: a run whose only rows are `watch` passed."""
    env = mk()
    _simple(env)
    rep = env.run()
    assert {r.status for r in rep.rows} == {"watch"}
    assert rep.outcome == "passed" and exit_code(rep) == 0


# ---- apt (rule 3) ----


def _apt_watch_doc(hv=None):
    h = _host("web1", "192.0.2.10", [APP])
    if hv is not None:
        h["hypervisor"] = HV | {"pre_risky": hv}
    return _doc([h])


def test_watch_apt_auto_applies(mk):
    """decision 0058 r3: auto rows are the any-hour batch and are applied."""
    env = mk(_apt_watch_doc())
    apt = FakeApt([_auto("examplelib"), _auto("examplepkg")])
    rep = env.run(apt=apt.fns())
    assert [n for n, _ in apt.applied] == [("examplelib", "examplepkg")]
    assert [(r.name, r.status) for r in rep.rows if r.tree == "apt"] == [
        ("examplelib", "apply_now"), ("examplepkg", "apply_now")]  # fmt: skip
    assert rep.outcome == "passed"


UNCONFIRMED = "security update (unconfirmed); "  # an unlabelled apt row's label (0080 R9)


def test_watch_apt_ships_unit_waits(mk):
    """decision 0058 r3/r4: a risky row (it ships a unit) waits even when it would be
    automatic inside the window (pre_risky none); a risky row with no net waits too; the auto
    row beside it still applies."""
    env = mk(_apt_watch_doc(hv="none"))
    apt = FakeApt([_auto("examplelib"), _risky("examplesvc")])
    rep = env.run(apt=apt.fns())
    assert [n for n, _ in apt.applied] == [("examplelib",)]
    rows = {r.name: r for r in rep.rows if r.tree == "apt"}
    assert rows["examplelib"].status == "apply_now"
    assert (rows["examplesvc"].status, rows["examplesvc"].why) == (
        "watch", UNCONFIRMED + _why("apt change restarts or needs a net"))  # fmt: skip
    env2 = mk(_apt_watch_doc())  # no hypervisor: needs_you on an approved host
    apt2 = FakeApt([_risky("examplesvc")])
    rep2 = env2.run(apt=apt2.fns())
    assert apt2.applied == []
    assert [(r.status, r.why) for r in rep2.rows if r.tree == "apt"] == [
        ("watch", UNCONFIRMED + _why("apt change restarts or needs a net"))]  # fmt: skip


def test_watch_apt_change_set_waits(mk):
    """decision 0058 r3: a change set (C1) that groups packages into one risky row is never
    the any-hour batch, even when one member alone would have been auto."""
    env = mk(_apt_watch_doc(hv="none"))
    grp = ("examplelib", "examplesvc")
    a = replace(_auto("examplelib"), status="risky", why="pulled in by examplesvc", group=grp)
    b = replace(_risky("examplesvc"), group=grp)
    apt = FakeApt([a, b])
    rep = env.run(apt=apt.fns())
    assert apt.applied == []
    assert [(r.name, r.status) for r in rep.rows if r.tree == "apt"] == [
        ("examplelib examplesvc", "watch")]  # fmt: skip


# ---- never: stale restarts, reboot work, reboots (rule 4) ----


def test_watch_never_reboots_or_restarts_stale(mk):
    """decision 0058 r4: a host that needs a reboot (reboot-required, pid 1 stale) inside its
    reboot window, with a stale unit inside its deploy window: no restart, no reboot, no
    container restart; every such row is `watch`, and no reboot need reaches the phase."""
    doc = _stale_doc()
    h = doc["hosts"][0]
    h["hypervisor"] = HV | {"pre_risky": "snapshot"}
    h["reboot"] = "allowed"
    h["windows"]["reboot"] = [["11:00", "13:00"]]  # NOW is 12:00 UTC
    doc["hypervisors"] = [{"id": "lab", "kind": "proxmox", "url": "https://pve1.example:8006",
                           "token_id": "autohotfix@pve!snap", "tls_fingerprint": "ab" * 32}]  # fmt: skip
    env = mk(doc)
    _inv(env, {APP: [], "/srv/exampleworker": [WORKER]})
    f = Fake([_scan(WORKER, orphans=((1, "systemd"),))])
    rebooted = []
    facts = BootFacts("6.1.0-1-amd64", "boot-1", True, "6.1.0-2-amd64")
    fns = RebootFns(facts=lambda runner, **kw: facts,
                    change=lambda *a, **k: rebooted.append(a) or pytest.fail("reboot"),
                    restart_ct=lambda *a, **k: rebooted.append(a) or pytest.fail("ct"))  # fmt: skip
    rep = env.run(**f.kw(), reboot=fns)
    assert f.pickups == [] and rebooted == []
    got = {(r.tree, r.name): (r.status, r.why) for r in rep.rows if r.tree in ("stale", "reboot")}
    assert got == {
        ("stale", WORKER): ("watch", _why("stale-library restart")),
        ("stale", "systemd"): ("watch", _why("reboot work")),
        ("reboot", "reboot"): ("watch", _why("reboot work")),
    }
    assert env.rows("change_started") == []
    assert rep.outcome == "passed" and exit_code(rep) == 0


def test_watch_apt_reboot_work_waits(mk):
    """decision 0058 r4/r5: an apt reboot_work row is `watch` "reboot work"."""
    env = mk(_apt_watch_doc())
    kernel = replace(_auto("linux-image-amd64"), status="reboot_work", why="kernel")
    apt = FakeApt([kernel])
    rep = env.run(apt=apt.fns())
    assert apt.applied == []
    assert [(r.status, r.why) for r in rep.rows if r.tree == "apt"] == [
        ("watch", UNCONFIRMED + _why("reboot work"))]  # fmt: skip


# ---- every other gate still applies (rule 6) ----


def test_watch_respects_pause_hold_kill(mk):
    """decision 0058 r6 (0033, 0026, 0034): pause, hold and kill switch each stop a host under
    watch before any runner is made."""
    until = (NOW + timedelta(hours=4)).isoformat()
    cases = [
        (PAUSE, "web1", {"by": "op", "reason": "maint", "until": until}, "paused"),
        (HOLD, "web1", {"host": "web1", "tag": "x", "reason": "rollback failed"}, "held"),
        (KILL_SET, None, {"by": "op", "reason": "incident"}, "kill_switch"),
    ]
    for kind, host, payload, status in cases:
        env = mk()
        _simple(env)
        _inv(env, {APP: []})
        env.append(kind, host, payload)
        rep = env.run()
        assert env.made == [] and env.changes == [], kind
        assert [(r.host, r.status) for r in rep.rows] == [("web1", status)], kind


def test_watch_rescan_after_the_apt_batch_is_watch(mk):
    """decision 0058 r4: a unit the any-hour apt batch made stale is `watch`, not queued for
    a later restart slot."""
    env = mk(_stale_doc())
    _inv(env, {APP: [], "/srv/exampleworker": [WORKER]})
    f = Fake([_scan(), _scan(WORKER)])
    apt = FakeApt([_auto("examplelib")])
    rep = env.run(**f.kw(), apt=apt.fns())
    assert [n for n, _ in apt.applied] == [("examplelib",)] and f.pickups == []
    assert [(r.name, r.status, r.why) for r in rep.rows if r.tree == "stale"] == [
        (WORKER, "watch", _why("stale-library restart"))]  # fmt: skip


# ---- the waiting clock (decision 0058 r6, decision 0030) ----


def _seen(env):
    s = env.store()
    try:
        with s.transaction() as c:
            found = c.execute("SELECT tree, name, first_seen FROM row_seen")
            return {(t, n): f for t, n, f in found}
    finally:
        s.close()


def test_watch_rows_not_marked_seen(mk):
    """decision 0058 r6: a `watch` row has no row_seen key, so its 0030 clock is not running."""
    env = mk()
    _simple(env)
    _inv(env, {APP: ["app.service"]})
    rep = env.run()
    assert _pip(rep) == [(APP, "examplepkg", "watch", _why("tree has an importing unit"))]
    assert _seen(env) == {}


def test_watch_row_stored_key_is_pruned(mk):
    """decision 0058 r6: a key stored earlier (carried forward from seen_keys) for a row that
    is now `watch` is pruned by mark_seen."""
    env = mk()
    _simple(env)
    _inv(env, {APP: ["app.service"]})
    s = env.store()
    try:
        with s.transaction() as c:
            c.execute("INSERT INTO row_seen (host_id, tree, name, first_seen) VALUES (?, ?, ?, ?)",
                      ("web1", APP, "examplepkg", (NOW - timedelta(days=5)).isoformat()))  # fmt: skip
    finally:
        s.close()
    env.run()
    assert _seen(env) == {}


def test_allowed_watch_row_keeps_clock(mk):
    """decision 0058 r6 / decision 0030: a row an allowed unitless tree may apply keeps a
    stored key, and a second run keeps its first_seen."""
    env = mk()
    _simple(env)
    _inv(env, {APP: []})
    env.outcomes["examplepkg"] = ("failed", True)
    env.run()
    first = _seen(env)
    assert list(first) == [(APP, "examplepkg")]
    env.run(now=lambda: NOW + timedelta(hours=1))
    assert _seen(env) == first


def test_clock_starts_at_first_run_after_signoff(mk):
    """decision 0058 r6 / decision 0030: a row that waited as `watch` starts its waiting clock at
    the first run after sign-off, so it does not jump the 72 h queue."""
    env = mk()
    _simple(env)
    _inv(env, {APP: ["app.service"]})
    env.run()
    assert _seen(env) == {}
    later = NOW + timedelta(hours=30)
    f = env.cfg / "v1.json"  # the sign-off: the host is approved, the toggle is moot
    cfg = json.loads(f.read_text())
    cfg["hosts"][0]["approved"] = True
    f.write_text(json.dumps(cfg))
    rep = env.run(now=lambda: later)
    assert rep.outcome != "did_not_run", rep.reason
    assert _seen(env) == {(APP, "examplepkg"): later.isoformat(timespec="microseconds")}
