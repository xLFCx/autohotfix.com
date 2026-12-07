# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""A rolled-back release is held everywhere (decision 0082): when a change's rollback makes
its new versions bad releases, the record, and the hold on every other host and tree.
Real `run_change` paths (FakeRunner-scripted, tests/engine/test_change.py), `run_once` with
fake lanes (tests/engine/test_run.py) and fake apt (tests/engine/test_run_apt.py). Nothing
contacts a host or the network."""

from __future__ import annotations

from dataclasses import replace

import pytest

from autohotfix.engine import _bad_release
from autohotfix.engine import change as change_mod
from autohotfix.engine._run_apt_change import _change as apt_change
from autohotfix.engine.change import ChangeResult
from autohotfix.engine.decide import Change, Decision, Waivers
from autohotfix.lanes.pip import PIP_LANE
from autohotfix.lanes.result import LaneResult, RollbackResult, Step
from autohotfix.state import bad_releases as br
from autohotfix.state.store import Store
from autohotfix.target.runner import FakeRunner
from tests.engine import test_change as tc
from tests.engine import test_run as trun
from tests.engine import test_run_apt as tapt
from tests.engine.test_run import APP, NOW, OLD, R, _body, _doc, _host, _summary
from tests.lanes.test_pip_lane import BASE_INSTALLED, TAG, good_fetcher, mk_row

# ---- the evidence, through the real pip change path (decisions 0022, 0026, 0082)


def test_health_fails_and_rollback_proven_is_a_bad_release():
    """The install passed its checks, the health check after the restart failed, the
    rollback proved the old version healthy: the new version is the evidenced cause."""
    bad_health = tc.restart(health=None) + [tc.curl("503")] * tc.HEALTH_TRIES
    res, _r = tc.go(
        [*tc.preflight(), *tc.probe(), *tc.preview(), *tc.probe(), *tc.lane(), *bad_health,
         *tc.rollback(), *tc.probe(pid=200, mono=2000), *tc.restart(pid=300, mono=3000)]
    )  # fmt: skip
    assert (res.outcome, res.rollback, res.installed_ok, res.restored) == (
        "failed", "ok", True, True)  # fmt: skip
    assert _bad_release.evidence(res) == "rolled_back"


def test_rollback_failed_is_a_bad_release_too():
    """decision 0026 host hold: the rollback itself failed; the cause is unknown, so the
    exact version is held elsewhere (cautious)."""
    bad_health = tc.restart(health=None) + [tc.curl("503")] * tc.HEALTH_TRIES
    res, _r = tc.go(
        [*tc.preflight(), *tc.probe(), *tc.preview(), *tc.probe(), *tc.lane(), *bad_health,
         *tc.rollback(install_rc=1, installed={**BASE_INSTALLED, "examplepkg": "1.2.3"}),
         *tc.probe(pid=200, mono=2000), *tc.restart(pid=300, mono=3000)]
    )  # fmt: skip
    assert res.rollback == "failed" and res.host_hold is True and res.restored is False
    assert _bad_release.evidence(res) == "rollback_failed"


def test_unhealthy_on_the_old_version_is_not_a_bad_release():
    """The package rollback proved the old version back, but the vhost still fails on it:
    the failure is not the new version's, so nothing is recorded (the host is held, 0026)."""
    bad = tc.web_reload(health=None) + [tc.curl("503", tc.WEB_URL)] * tc.HEALTH_TRIES
    tail = [*tc.rollback(), *tc.web_reload(health=None),
            *[tc.curl("503", tc.WEB_URL)] * tc.HEALTH_TRIES]  # fmt: skip
    res, _r = tc.go([*tc.web_pre(), *tc.lane(), *bad, *tail],
                    cfg=tc.mk_cfg([], web=[tc.mk_web()]))  # fmt: skip
    assert res.rollback == "failed" and res.host_hold is True and res.restored is True
    assert _bad_release.evidence(res) is None


def test_install_that_failed_by_itself_is_not_a_bad_release():
    """The lane failed after the install (here a broken range found by `pip check`): the
    install did not pass its own checks, which may be the tree or the host, never proof
    against the release elsewhere."""
    res, _r = tc.go([*tc.preflight(), *tc.probe(), *tc.preview(), *tc.probe(),
                     *tc.lane(tc.dep_fail_lane()), *tc.rollback(manifest=False),
                     *tc.verify_only()])  # fmt: skip
    assert res.rollback == "ok" and res.installed_ok is False
    assert _bad_release.evidence(res) is None


def test_nothing_changed_is_not_a_bad_release():
    """Failed before any install (a failed backup), a refusal, a pass: nothing to hold."""
    s = tc.Script().result("backup", tc.ok(rc=1)).stop_after("backup")
    res, _r = tc.go([*tc.preflight(), *tc.probe(), *tc.preview(), *tc.probe(), *tc.lane(s)])
    assert res.outcome == "failed" and res.lane.install_sent is False
    lane = LaneResult("failed", True, None, (), (), (), install_sent=False)
    for r in (
        res,
        ChangeResult("failed", True, lane, (), "failed", (), None, True),
        ChangeResult("did_not_run", True, None, (), "not_needed", (), "x", False),
        ChangeResult(
            "passed",
            True,
            replace(lane, outcome="passed", install_sent=True),
            (),
            "not_needed",
            (),
            None,
            False,
            installed_ok=True,
        ),
    ):
        assert _bad_release.evidence(r) is None


def test_prewrite_refuses_a_change_that_would_install_a_bad_release():
    """decision 0082: the pre-write re-preview's change set is checked against the bad
    releases, before any write, with the package hold's words (0081 r4)."""
    config, host, tree = tc.mk_cfg()
    r = FakeRunner([*tc.preflight(), *tc.probe(), *tc.preview()])
    started: list[int] = []
    c = tc.Clock()
    res = change_mod.run_change(
        PIP_LANE, r, config, host, tree, mk_row(), good_fetcher(), tc.NOW, Waivers(), TAG,
        sleep=c.sleep, clock=c.now, pkg_holds={}, bad_releases=_bad("examplepkg", "1.2.3"),
        on_write_start=lambda: started.append(1),
    )  # fmt: skip
    r.assert_done()
    assert res.outcome == "did_not_run" and started == [] and tc._writes(r) == []
    assert res.refused.startswith("would pull in held package examplepkg (bad release: ")


def test_change_without_bad_releases_read_runs_nothing():
    """decision 0021: None (not read) refuses before the runner sees a single command."""
    config, host, tree = tc.mk_cfg()
    res = change_mod.run_change(PIP_LANE, FakeRunner([]), config, host, tree, mk_row(),
                                good_fetcher(), tc.NOW, Waivers(), TAG, pkg_holds={})  # fmt: skip
    assert res.outcome == "did_not_run" and res.refused == br.NOT_READ


def _bad(name, version, kind="pip", host="web9", tree="/srv/elsewhere"):
    b = br.BadRelease(kind, name, version, host, tree, "2026-11-24T11:00:00+00:00",
                      "rolled_back", "run-0", 1)  # fmt: skip
    return {(kind, name, version): b}


# ---- the fleet: the rolled-back host records it, every other host holds it


@pytest.fixture
def mk(tmp_path):
    n = iter(range(1000))

    def make(doc=None):
        d = tmp_path / f"env{next(n)}"
        d.mkdir()
        return trun.Env(d, doc or _doc())

    return make


def _two_hosts(mk):
    env = mk(_doc([_host("web1", "192.0.2.10", [APP]), _host("web2", "192.0.2.11", [APP])]))
    for h in ("web1", "web2"):
        env.lane.inv[(h, APP)] = {"opentelemetry-api": "1.45.0"}
    env.fetcher.bodies["opentelemetry-api"] = _body({"1.45.0": OLD, "1.46.0": OLD})
    return env


def _lane(name, old, new, install_sent=True, outcome="passed", more=()):
    d = Decision("apply", "all checks passed", None, (Change(name, old, new), *more))
    return LaneResult(outcome, True, d, (), (), (), install_sent=install_sent)


def _failing_on(host, **kw):
    """A change that fails on `host` after a passed install and rolls back (proven unless
    kw says otherwise); passes everywhere else."""
    seen: list[tuple[str, str, str]] = []

    def change(lane, runner, cfg, h, tree, row, fetcher, now, waivers, tag, **k):
        name, new = row.named[0]
        seen.append((h.id, name, new))
        k["on_write_start"]()
        if h.id != host:
            return ChangeResult("passed", True, _lane(name, "1.45.0", new), (), "not_needed",
                                (), None, False)  # fmt: skip
        rb = kw.get("rollback", "ok")
        return ChangeResult("failed", True, _lane(name, "1.45.0", new, more=kw.get("more", ())),
                            (), rb, (), None, rb != "ok",
                            installed_ok=kw.get("installed_ok", True),
                            restored=kw.get("restored", rb == "ok"))  # fmt: skip

    return change, seen


def test_rollback_on_one_host_holds_the_release_on_every_other_host(mk):
    """decision 0082: web1 rolls back opentelemetry-api 1.46.0; it is recorded once, web1's
    row says it is now held everywhere, and web2 (later in the SAME run, and every later run)
    never installs it: `held_upstream` with the bad release's why."""
    env = _two_hosts(mk)
    change, seen = _failing_on("web1")
    rep = env.run(change=change)
    assert seen == [("web1", "opentelemetry-api", "1.46.0")]  # web2 never tried it
    (row,) = env.rows(br.SET)
    assert row.host_id == "web1" and row.payload["version"] == "1.46.0"
    assert row.payload["cause"] == "rolled_back" and row.payload["tree"] == APP
    w1 = next(r for r in rep.rows if r.host == "web1")
    assert w1.why.endswith("; opentelemetry-api==1.46.0 now held on every other host as a "
                           "bad release (decision 0082)")  # fmt: skip
    (ch,) = env.rows("change_pip")
    assert ch.payload["bad_releases"] == ["opentelemetry-api==1.46.0"]
    w2 = next(r for r in rep.rows if r.host == "web2")
    assert (w2.status, w2.target) == ("held_upstream", "1.46.0")
    assert w2.why.startswith(
        f"bad release: opentelemetry-api 1.46.0 was rolled back on web1 {APP} at "
    )
    assert [r["status"] for r in _summary(env)["rows"] if r["host"] == "web2"] == ["held_upstream"]
    seen.clear()
    rep2 = env.run(change=change)
    assert seen == []  # web1's tree waits for a person (0023); web2 is held
    w2 = next(r for r in rep2.rows if r.host == "web2")
    assert w2.status == "held_upstream" and w2.why.startswith("bad release: ")
    w1 = next(r for r in rep2.rows if r.host == "web1")
    assert w1.status == "needs_human"  # the host that rolled back keeps its needs-you row


def test_a_newer_release_is_not_held(mk):
    """decision 0082: it lifts by itself once a newer release is out: the row targets the
    newer version, which is not the bad one."""
    env = _two_hosts(mk)
    env.append(br.SET, "web1", _set_payload("opentelemetry-api", "1.46.0"))
    env.fetcher.bodies["opentelemetry-api"] = _body({"1.45.0": OLD, "1.46.0": OLD, "1.46.1": OLD})
    rep = env.run()
    assert sorted((c[0], c[3]) for c in env.changes) == [("web1", "1.46.1"), ("web2", "1.46.1")]
    assert {r.status for r in rep.rows} == {"apply_now"}


def test_admin_release_lifts_it(mk):
    """decision 0082: after a `bad_release_release`, the version installs again."""
    env = _two_hosts(mk)
    env.append(br.SET, "web1", _set_payload("opentelemetry-api", "1.46.0"))
    env.append(br.RELEASE, None, {"kind": "pip", "package": "opentelemetry-api",
                                  "version": "1.46.0", "by": "op", "reason": "fixed"})  # fmt: skip
    env.run()
    assert sorted(c[0] for c in env.changes) == ["web1", "web2"]


def test_pulled_in_bad_release_is_held(mk):
    """decision 0082 reuses 0081 r4's pull-in check: a candidate whose change set would
    install the bad release is `held_upstream`, never admissible."""
    env = mk()
    env.lane = trun.PullInLane({}, {"web-framework": ("opentelemetry-api",)})
    trun._simple(env, ("web-framework", "beta"))
    env.append(br.SET, "web9", _set_payload("opentelemetry-api", "2.0.0"))
    rep = env.run()
    assert [c[2] for c in env.changes] == ["beta"]
    row = next(r for r in rep.rows if r.name == "web-framework")
    assert row.status == "held_upstream"
    assert row.why.startswith("would pull in held package opentelemetry-api (bad release: ")


def test_npm_bad_release_does_not_hold_pip(mk):
    """decision 0082: each ecosystem is keyed separately."""
    env = _two_hosts(mk)
    env.append(br.SET, "web1", _set_payload("opentelemetry-api", "1.46.0", kind="npm"))
    env.run()
    assert sorted(c[0] for c in env.changes) == ["web1", "web2"]


@pytest.mark.parametrize(
    ("kw", "recorded"),
    [
        ({"rollback": "failed", "restored": False}, "rollback_failed"),
        ({"rollback": "failed", "restored": None}, "rollback_failed"),
        ({"rollback": "failed", "restored": True}, None),  # unhealthy on the old version
        ({"installed_ok": False}, None),  # the install failed by itself
    ],
)
def test_record_only_on_evidence(mk, kw, recorded):
    env = _two_hosts(mk)
    change, _seen = _failing_on("web1", **kw)
    env.run(change=change)
    rows = env.rows(br.SET)
    assert [r.payload["cause"] for r in rows] == ([recorded] if recorded else [])


SEVERAL = (
    "packages moved together, so no single release is marked bad "
    "(which one broke it is unknown; hold the culprit with a package hold if it is known) (decision 0082)"
)


def test_multi_package_lane_records_nothing(mk):
    """decision 0082 (op 2026-12-07): a change that moved several packages together (co-movers,
    a dependency it pulled in or added) records NOTHING, even after a proven rollback: which
    one broke it is unknown. The failing row says so; another host is not held."""
    env = _two_hosts(mk)
    more = (Change("opentelemetry-sdk", "1.45.0", "1.46.0"), Change("protobuf", None, "6.0.1"))
    change, seen = _failing_on("web1", more=more)
    rep = env.run(change=change)
    assert env.rows(br.SET) == []
    w1 = next(r for r in rep.rows if r.host == "web1")
    assert w1.why.endswith(f"; 3 {SEVERAL}")
    assert "now held" not in w1.why
    (ch,) = [c for c in env.rows("change_pip") if c.host_id == "web1"]
    assert "bad_releases" not in ch.payload
    assert ("web2", "opentelemetry-api", "1.46.0") in seen  # nothing held: web2 installs


def test_unchanged_entries_do_not_count_as_moved_packages(mk):
    """decision 0082: only the real change set counts; an entry at the same version (1.0 ==
    1.0.0) is not a package the change moved, so one real change still records."""
    env = _two_hosts(mk)
    change, _seen = _failing_on("web1", more=(Change("protobuf", "6.0", "6.0.0"),))
    env.run(change=change)
    assert [(r.payload["package"], r.payload["version"]) for r in env.rows(br.SET)] == [
        ("opentelemetry-api", "1.46.0")]  # fmt: skip


def test_malformed_bad_release_row_stops_the_run(mk):
    """decision 0021: unreadable bad releases are never "none held": did_not_run, no host."""
    env = _two_hosts(mk)
    env.append(br.SET, "web1", _set_payload("opentelemetry-api", "1.46.0") | {"cause": "?"})
    rep = env.run()
    assert rep.outcome == "did_not_run" and env.made == [] and env.changes == []
    assert rep.reason.startswith("cannot read bad releases: ")


def test_plan_without_bad_releases_read_is_did_not_run(mk):
    from autohotfix.config import load_live
    from autohotfix.engine._run_plan import plan_host

    env = mk()
    trun._simple(env)
    cfg = load_live(env.cfg)[1]
    (host,) = cfg.hosts
    ctx = replace(env.ctx(), pkg_holds={})
    plan = plan_host(ctx, cfg, host, R("web1"), {}, NOW)
    assert [(r.status, r.why) for r in plan.rows] == [("did_not_run", br.NOT_READ)]
    assert env.lane.previews == []


def _set_payload(pkg, version, kind="pip"):
    return {"kind": kind, "package": pkg, "version": version, "old": "1.45.0", "tree": APP,
            "tag": "run-0", "cause": "rolled_back", "by": "autohotfix", "reason": "r"}  # fmt: skip


# ---- apt (decisions 0028, 0046): the same record and the same hold


def test_apt_rollback_after_a_unit_failure_records_the_bad_release(mk):
    """The apply passed, a shipped unit failed after it, the proven rollback brought it
    back (decision 0046 r4): `apt` bad release, tree `apt`."""
    env = mk(tapt._apt_doc(hv="none"))
    apt = tapt.FakeApt([tapt._svc((tapt.OTHER_UNIT,))])
    rep = env.run(apt=replace(apt.fns(), pickup=tapt.FakePickup()),
                  probe=tapt._states("active", "failed", "active"))  # fmt: skip
    (row,) = env.rows(br.SET)
    assert (row.payload["kind"], row.payload["package"], row.payload["version"]) == (
        "apt", "examplesvc", "1.0-2")  # fmt: skip
    assert row.payload["tree"] == "apt" and row.payload["cause"] == "rolled_back"
    assert "examplesvc==1.0-2 now held on every other host" in tapt._row(rep, "examplesvc").why


def test_apt_change_of_two_packages_records_nothing(mk):
    """decision 0082: an apt change set of two packages (a lockstep risky set) that fails a
    shipped unit and rolls back records nothing; its row says the packages moved together."""
    env = mk(tapt._apt_doc(hv="none"))
    rows = [
        replace(r, units=(tapt.OTHER_UNIT,)) for r in tapt._set(["examplesvc", "examplesvc-data"])
    ]
    apt = tapt.FakeApt(rows)
    rep = env.run(apt=replace(apt.fns(), pickup=tapt.FakePickup()),
                  probe=tapt._states("active", "failed", "active"))  # fmt: skip
    (ch,) = env.rows("change_apt")
    assert ch.payload["outcome"] == "failed" and ch.payload["rollback"] == "ok"
    assert env.rows(br.SET) == []
    assert tapt._row(rep, "examplesvc examplesvc-data").why.endswith(f"; 2 {SEVERAL}")


def test_apt_apply_failure_by_itself_is_not_recorded(mk):
    """A failed apt apply (rc 100: dpkg error) rolled back is not evidence against the
    release elsewhere."""
    env = mk(tapt._apt_doc(hv="none"))
    env.run(apt=tapt.FakeApt([tapt._auto("examplelib")], outcome="failed").fns())
    assert env.rows(br.SET) == []


def test_apt_unproven_rollback_records_cautiously():
    """decision 0026: the apt rollback not proven: recorded as `rollback_failed`."""
    rows = [tapt._auto("examplelib")]
    res = LaneResult("failed", True, None, (Step("verify", False, "unit failed"),), (), (),
                     install_sent=True)  # fmt: skip

    class Ctx:
        class apt:  # a namespace standing in for AptFns
            @staticmethod
            def rollback(runner, res):
                return RollbackResult(False, True, (Step("versions restored", False, "x"),))

    got = apt_change(Ctx, None, res, rows, installed_ok=True)
    assert (got.rollback, got.restored) == ("failed", False)
    assert _bad_release.evidence(got) == "rollback_failed"


def test_apt_bad_release_is_excluded_and_held_upstream(mk):
    """decision 0082: an apt candidate whose exact new version is a bad release is excluded
    like a package hold (planned again with it excluded): `held_upstream`, not installed;
    the other package still applies."""
    env = mk(tapt._apt_doc())
    env.append(br.SET, "web9", _set_payload("examplepkg", "1.0-2", kind="apt") | {"tree": "apt"})
    apt = tapt.ExcludingApt([tapt._auto("examplelib"), tapt._auto("examplepkg")])
    rep = env.run(apt=apt.fns())
    assert apt.excludes == [(), ("examplepkg",)]
    assert [names for names, _ in apt.applied] == [("examplelib",)]
    row = tapt._row(rep, "examplepkg")
    assert (row.status, row.target) == ("held_upstream", "1.0-2")
    assert "bad release: examplepkg 1.0-2 was rolled back on web9 apt at " in row.why


def test_apt_newer_candidate_is_not_held(mk):
    env = mk(tapt._apt_doc())
    env.append(br.SET, "web9", _set_payload("examplepkg", "1.0-2", kind="apt") | {"tree": "apt"})
    apt = tapt.ExcludingApt([tapt.AptRow(tapt._up("examplepkg", new="1.0-3"), "auto", "",
                                         tapt.DEB.format("examplepkg", "1.0-1"))])  # fmt: skip
    env.run(apt=apt.fns())
    assert apt.excludes == [()] and [n for n, _ in apt.applied] == [("examplepkg",)]


def test_store_round_trip_after_record_reads_the_new_row(tmp_path):
    """The run's map is read again after a record, so later changes of the same run see it."""
    s = Store(tmp_path / "s.db")
    try:
        ch = ChangeResult("failed", True, _lane("foo", "1.0", "1.1"), (), "ok", (), None, False,
                          installed_ok=True, restored=True)  # fmt: skip
        assert _bad_release.record(s, "web1", APP, "pip", ch, "t1") == (["foo==1.1"], 0)
        assert _bad_release.record(s, "web1", APP, "stale", ch, "t2") == ([], 0)
        two = replace(ch, lane=_lane("foo", "1.0", "1.1", more=(Change("bar", "1", "2"),)))
        assert _bad_release.record(s, "web1", APP, "pip", two, "t3") == ([], 2)
        assert _bad_release.note([], 2).startswith("; 2 packages moved together")
        assert set(br.open_bad_releases(s)) == {("pip", "foo", "1.1")}
    finally:
        s.close()
