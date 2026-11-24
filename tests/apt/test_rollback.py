# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt rollback from saved .deb copies (FakeRunner; no network)."""

from __future__ import annotations

from autohotfix.apt.rollback import _INSTALL, rollback_apt
from autohotfix.lanes.result import LaneResult
from autohotfix.target.runner import FakeRunner
from tests.apt._helpers import DEB, query, res, step, ver

CONFIGURE = ["dpkg", "--configure", "-a"]
RESTORE = _INSTALL + [DEB]


def failed_run(**kw):
    base = {
        "outcome": "failed",
        "all_checks_ran": False,
        "decision": None,
        "steps": (),
        "backups": (DEB,),
        "root_drift": (),
        "install_sent": True,
        "before": {"examplepkg": "1.0-1"},
    }
    base.update(kw)
    return LaneResult(**base)


def script(final="1.0-1", audit="", configure_rc=0):
    return [
        step(CONFIGURE, res(configure_rc)),
        step(RESTORE, res(0)),
        step(query("examplepkg"), ver("examplepkg", final)),
        step(["dpkg", "--audit"], res(0, audit)),
    ]


def test_rollback_after_interrupted_install_in_order():
    r = FakeRunner(script())
    out = rollback_apt(r, failed_run())
    r.assert_done()
    assert (out.ok, out.all_checks_ran) == (True, True)
    assert r.calls[0].argv[-3:] == CONFIGURE and r.calls[1].argv[-2:] == ["--", DEB]
    assert all(isinstance(a, str) for c in r.calls for a in c.argv)


def test_final_versions_differ_is_not_ok():
    out = rollback_apt(FakeRunner(script(final="1.0-2")), failed_run())
    assert not out.ok and out.all_checks_ran


def test_dirty_audit_is_not_ok():
    out = rollback_apt(FakeRunner(script(audit="package x half-configured")), failed_run())
    assert not out.ok and out.all_checks_ran


def test_configure_failure_is_not_ok_but_continues():
    r = FakeRunner(script(configure_rc=1))
    out = rollback_apt(r, failed_run())
    r.assert_done()
    assert not out.ok and out.all_checks_ran


def test_dpkg_query_timeout_means_checks_did_not_run():
    s = script()
    s[2] = step(query("examplepkg"), res(timed_out=True))
    out = rollback_apt(FakeRunner(s), failed_run())
    assert not out.ok and not out.all_checks_ran


def test_nothing_to_restore_from_is_not_ok():
    r = FakeRunner([])
    out = rollback_apt(r, failed_run(backups=()))
    assert not out.ok and not out.all_checks_ran and not r.calls


def test_hostile_deb_path_refused():
    r = FakeRunner([])
    out = rollback_apt(r, failed_run(backups=("-oAPT::x=1",)))
    assert not out.ok and not r.calls
