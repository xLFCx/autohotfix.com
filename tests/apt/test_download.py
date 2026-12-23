# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Packages are fetched before the change starts (decision 0083; FakeRunner, no network)."""

from __future__ import annotations

import pytest

from autohotfix.apt import download as mod
from autohotfix.apt.apply import apply_apt
from autohotfix.target.runner import FakeRunner, TargetUnreachable
from tests.apt._helpers import fetched, query, res, row, snap, step, ver
from tests.apt.test_apply import audit, closure, inst

FETCH = (
    "E: Failed to fetch http://mirror.example/examplepkg_1.0-2_amd64.deb  Connection timed out\n"
    "E: Unable to fetch some archives, maybe run apt-get update or try with --fix-missing?"
)
LOCK = "E: Could not get lock /var/lib/dpkg/lock-frontend"


@pytest.fixture(autouse=True)
def pauses(monkeypatch):
    got: list[float] = []
    monkeypatch.setattr(mod.time, "sleep", got.append)
    return got


def before():
    return step(query("examplepkg"), ver("examplepkg", "1.0-1"))


def rest():
    return [
        snap(),
        closure(),
        inst(res(0, "Setting up examplepkg")),
        step(query("examplepkg"), ver("examplepkg", "1.0-2")),
        audit(),
        snap("1.0-2"),
    ]


def run(script):
    started: list[int] = []
    r = FakeRunner(script)
    out = apply_apt(r, [row()], "t", lambda: started.append(1))
    r.assert_done()
    return r, out, started


def untouched(out, started):
    assert out.outcome == "did_not_run" and not started
    assert not out.install_sent and not out.write_sent
    assert out.steps[-1].name == mod.DOWNLOAD_STEP and not out.steps[-1].ok


def test_a_failed_download_installs_nothing_and_is_did_not_run(pauses):
    bad = fetched([row()], res(100, err=FETCH))
    _, out, started = run([before(), bad, bad, bad])
    untouched(out, started)
    assert not out.all_checks_ran and pauses == [mod.DOWNLOAD_PAUSE_S] * 2
    detail = out.steps[-1].detail
    assert "nothing installed" in detail and "after 3 tries" in detail
    assert "Connection timed out" in detail


def test_a_later_try_that_works_goes_on_to_the_install():
    bad = fetched([row()], res(100, err=FETCH))
    _, out, started = run([before(), bad, fetched([row()]), *rest()])
    assert (out.outcome, out.all_checks_ran, started) == ("passed", True, [1])
    assert next(s for s in out.steps if s.name == mod.DOWNLOAD_STEP).detail == "try 2 of 3"


def test_an_error_that_is_not_a_fetch_error_is_not_tried_again(pauses):
    err = "E: dpkg was interrupted, you must manually run 'dpkg --configure -a'"
    _, out, started = run([before(), fetched([row()], res(100, err=err))])
    untouched(out, started)
    assert not pauses and "dpkg was interrupted" in out.steps[-1].detail


def test_a_held_lock_keeps_the_words_the_run_reads_as_busy(pauses):
    _, out, started = run([before(), fetched([row()], res(100, err=LOCK))])
    untouched(out, started)
    assert not pauses and "lock is held" in out.steps[-1].detail


@pytest.mark.parametrize("bad", [res(0, timed_out=True), res(0, overflow=True)])
def test_a_download_that_never_answered_is_did_not_run(bad):
    _, out, started = run([before(), fetched([row()], bad)])
    untouched(out, started)


def test_an_unreachable_host_during_the_download_is_did_not_run():
    _, out, started = run([before(), fetched([row()], TargetUnreachable("gone", ""))])
    untouched(out, started)


def test_all_tries_share_one_time_limit(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(mod.time, "monotonic", lambda: now[0])

    class Slow(FakeRunner):
        def run(self, argv, **kw):
            if "--download-only" in argv:
                now[0] += 1000.0
            return super().run(argv, **kw)

    bad = fetched([row()], res(100, err=FETCH))
    r = Slow([before(), bad, bad])
    out = apply_apt(r, [row()], "t", lambda: None)
    r.assert_done()  # a third try would start after the limit
    assert out.outcome == "did_not_run"
    assert [c.timeout for c in r.calls[1:]] == [1800.0, 800.0]


def test_the_download_never_installs_and_takes_the_exact_set():
    r, _, _ = run([before(), fetched([row()]), *rest()])
    argv = r.calls[1].argv
    for flag in ("--download-only", "--only-upgrade", "--no-remove", "--no-install-recommends"):
        assert flag in argv
    assert argv[-2:] == ("--", "examplepkg=1.0-2") or argv[-2:] == ["--", "examplepkg=1.0-2"]
