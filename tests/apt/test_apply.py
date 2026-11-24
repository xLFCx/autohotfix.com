# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt apply: exact install, verify on the host (FakeRunner; no network)."""

from __future__ import annotations

import pytest

from autohotfix.apt.apply import _INSTALL, WRITE_ENV, apply_apt
from autohotfix.target.runner import FakeRunner, TargetUnreachable
from tests.apt._helpers import DEB, query, res, row, snap, step, ver

INSTALL = _INSTALL + ["examplepkg=1.0-2"]


def inst(result):
    return (WRITE_ENV + INSTALL, None, result)


def audit(out=""):
    return step(["dpkg", "--audit"], res(0, out))


def run(script, rows=None):
    started = []
    r = FakeRunner(script)
    out = apply_apt(r, rows or [row()], "t", lambda: started.append(1))
    return r, out, started


def test_happy_path():
    r, out, started = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(0, "Setting up examplepkg")),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit(),
            snap("1.0-2"),
        ]
    )
    r.assert_done()
    assert (out.outcome, out.all_checks_ran, out.decision) == ("passed", True, None)
    assert started == [1] and out.install_sent and out.write_sent
    assert out.backups == (DEB,)
    assert out.before == {"examplepkg": "1.0-1"} and out.after == {"examplepkg": "1.0-2"}
    assert r.calls[2].timeout == 1800
    assert "examplepkg=1.0-2" in r.calls[2].argv and r.calls[2].argv[-2] == "--"
    assert all(isinstance(a, str) for c in r.calls for a in c.argv)


def test_installed_version_moved_never_installs():
    r, out, started = run([step(query("examplepkg"), ver("examplepkg", "1.0-9"))])
    r.assert_done()
    assert out.outcome == "did_not_run" and not started and not out.install_sent
    assert "installed version moved" in out.steps[-1].name


@pytest.mark.parametrize("bad", [row("excluded"), row("held_back"), row(deb=None)])
def test_gate_refuses_before_any_call(bad):
    r, out, started = run([], [bad])
    assert out.outcome == "did_not_run" and not started and not r.calls


def test_interrupted_dpkg_is_failed():
    err = "E: dpkg was interrupted, you must manually run 'dpkg --configure -a'"
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(100, err=err)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit("package examplepkg is half-configured"),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and out.install_sent and out.all_checks_ran


LOCK = "E: Could not get lock /var/lib/dpkg/lock-frontend"


def test_lock_before_dpkg_is_did_not_run_when_host_untouched():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(100, err=LOCK)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit(),
        ]
    )
    assert out.outcome == "did_not_run" and not out.install_sent and out.all_checks_ran


def test_lock_but_versions_moved_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(100, err=LOCK)),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit(),
        ]
    )
    assert out.outcome == "failed" and out.install_sent


def test_lock_but_dirty_audit_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(100, err=LOCK)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit("package x half-configured"),
        ]
    )
    assert out.outcome == "failed" and out.install_sent


def test_lock_after_unpack_is_failed():
    err = "E: Could not get lock /var/lib/dpkg/lock-frontend"
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(100, "Unpacking examplepkg (1.0-2) over (1.0-1)", err)),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit(),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and out.install_sent


def test_verify_mismatch_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(0)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit(),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and out.all_checks_ran
    assert "want 1.0-2" in next(x for x in out.steps if x.name == "versions verified").detail


def test_dirty_audit_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(0)),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit("package x is not configured"),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and out.all_checks_ran


@pytest.mark.parametrize("outcome", [res(timed_out=True), TargetUnreachable("down", "")])
def test_install_timeout_or_drop_is_failed_unverified(outcome):
    _, out, _ = run([step(query("examplepkg"), ver("examplepkg", "1.0-1")), snap(), inst(outcome)])
    assert out.outcome == "failed" and not out.all_checks_ran and out.install_sent


def test_verify_read_failure_is_failed_not_passed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(0)),
            step(query("examplepkg"), res(timed_out=True)),
            audit(),
            snap("1.0-2"),
        ]
    )
    assert out.outcome == "failed" and not out.all_checks_ran


def _verify_script(post):
    return [
        step(query("examplepkg"), ver("examplepkg", "1.0-1")),
        snap(),
        inst(res(0)),
        step(query("examplepkg"), ver("examplepkg", "1.0-2")),
        audit(),
        post,
    ]


def test_extra_removal_is_failed_and_named():
    _, out, _ = run(_verify_script(snap("1.0-2", omit=("libother1",))))
    assert out.outcome == "failed" and "libother1 removed" in out.steps[-1].detail


def test_extra_new_package_is_failed():
    _, out, _ = run(_verify_script(snap("1.0-2", extra="newdep\t1.0\tii \n")))
    assert out.outcome == "failed" and "newdep newly installed" in out.steps[-1].detail


def test_unrelated_version_change_is_failed():
    s = _verify_script(snap("1.0-2"))
    s[-1] = step(
        __import__("tests.apt._helpers", fromlist=["x"]).SNAP_ARGV,
        res(0, "examplepkg\t1.0-2\tii \notherpkg\t2.0-2\tii \nlibother1\t3.1-1\tii \n"),
    )
    _, out, _ = run(s)
    assert out.outcome == "failed" and "otherpkg changed" in out.steps[-1].detail


def test_snapshot_before_write_failing_is_did_not_run():
    r, out, started = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            step(
                [
                    "dpkg-query",
                    "-W",
                    "-f",
                    "${binary:Package}\\t${Version}\\t${db:Status-Abbrev}\\n",
                ],
                res(1),
            ),
        ]
    )
    assert out.outcome == "did_not_run" and not started and r.calls[-1:] != []


def test_install_argv_has_no_remove_and_needrestart_suspended():
    r, _, _ = run(_verify_script(snap("1.0-2")))
    argv = r.calls[2].argv
    assert "--no-remove" in argv and "NEEDRESTART_SUSPEND=1" in argv[:8]


def test_oserror_during_install_is_failed_with_facts():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(OSError("pipe broke")),
        ]
    )
    assert out.outcome == "failed" and not out.all_checks_ran and out.install_sent
    assert out.before == {"examplepkg": "1.0-1"} and out.backups == (DEB,)


def test_oserror_after_install_is_failed_with_facts():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            snap(),
            inst(res(0)),
            step(query("examplepkg"), OSError("boom")),
        ]
    )
    assert out.outcome == "failed" and not out.all_checks_ran and out.write_sent
    assert out.before == {"examplepkg": "1.0-1"} and out.backups == (DEB,)
