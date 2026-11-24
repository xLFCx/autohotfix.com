# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apt apply: exact install, verify on the host (FakeRunner; no network)."""

from __future__ import annotations

import pytest

from autohotfix.apt.apply import _INSTALL, apply_apt
from autohotfix.target.runner import FakeRunner, TargetUnreachable
from tests.apt._helpers import DEB, query, res, row, step, ver

INSTALL = _INSTALL + ["examplepkg=1.0-2"]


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
            step(INSTALL, res(0, "Setting up examplepkg")),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit(),
        ]
    )
    r.assert_done()
    assert (out.outcome, out.all_checks_ran, out.decision) == ("passed", True, None)
    assert started == [1] and out.install_sent and out.write_sent
    assert out.backups == (DEB,)
    assert out.before == {"examplepkg": "1.0-1"} and out.after == {"examplepkg": "1.0-2"}
    assert r.calls[1].timeout == 1800
    assert "examplepkg=1.0-2" in r.calls[1].argv and r.calls[1].argv[-2] == "--"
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
            step(INSTALL, res(100, err=err)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit("package examplepkg is half-configured"),
        ]
    )
    assert out.outcome == "failed" and out.install_sent and out.all_checks_ran


def test_lock_before_dpkg_is_did_not_run():
    err = "E: Could not get lock /var/lib/dpkg/lock-frontend"
    _, out, _ = run(
        [step(query("examplepkg"), ver("examplepkg", "1.0-1")), step(INSTALL, res(100, err=err))]
    )
    assert out.outcome == "did_not_run" and not out.install_sent


def test_lock_after_unpack_is_failed():
    err = "E: Could not get lock /var/lib/dpkg/lock-frontend"
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            step(INSTALL, res(100, "Unpacking examplepkg (1.0-2) over (1.0-1)", err)),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit(),
        ]
    )
    assert out.outcome == "failed" and out.install_sent


def test_verify_mismatch_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            step(INSTALL, res(0)),
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            audit(),
        ]
    )
    assert out.outcome == "failed" and out.all_checks_ran
    assert "want 1.0-2" in out.steps[-2].detail


def test_dirty_audit_is_failed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            step(INSTALL, res(0)),
            step(query("examplepkg"), ver("examplepkg", "1.0-2")),
            audit("package x is not configured"),
        ]
    )
    assert out.outcome == "failed" and out.all_checks_ran


@pytest.mark.parametrize("outcome", [res(timed_out=True), TargetUnreachable("down", "")])
def test_install_timeout_or_drop_is_failed_unverified(outcome):
    _, out, _ = run([step(query("examplepkg"), ver("examplepkg", "1.0-1")), step(INSTALL, outcome)])
    assert out.outcome == "failed" and not out.all_checks_ran and out.install_sent


def test_verify_read_failure_is_failed_not_passed():
    _, out, _ = run(
        [
            step(query("examplepkg"), ver("examplepkg", "1.0-1")),
            step(INSTALL, res(0)),
            step(query("examplepkg"), res(timed_out=True)),
            audit(),
        ]
    )
    assert out.outcome == "failed" and not out.all_checks_ran
