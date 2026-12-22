# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The window and the stops are read again once the safety net is taken (engine/_run_recheck.py,
decisions 0029, 0033, 0034, 0048): a net can take an hour. Fakes only, no host, no network."""

from __future__ import annotations

from datetime import timedelta
from itertools import count

import pytest

from autohotfix.reboot.fns import RebootFns
from autohotfix.state.controls import KILL_SET, PAUSE
from tests.engine.test_run import NOW
from tests.engine.test_run_apt import _apt_doc, _risky, _row
from tests.engine.test_run_net import FakeBackend, Hv, NetApt
from tests.engine.test_run_net import mk as mk  # noqa: PLC0414 - the fixture
from tests.engine.test_run_reboot import MINE, NEEDY, T, _cfgdoc, _hostdoc, _reboot_rows


class SlowBackend(FakeBackend):
    """Its take runs `during`, as time passes or a person acts."""

    def __init__(self, during):
        super().__init__()
        self.during = during

    def take(self, *a):
        self.during()
        return super().take(*a)


def _case(env, what):
    """(the clock, what happens during the take, the reason expected)."""
    clock = [NOW]

    def closes():
        clock[0] = NOW + timedelta(hours=9)

    acts = {
        "window": (closes, "window closed while the safety net was taken (decision 0029)"),
        "kill": (lambda: env.append(KILL_SET, None, {"by": "op", "reason": "stop"}),
                 "kill switch set"),
        "pause": (lambda: env.append(PAUSE, "web1", {
            "host": "web1", "by": "op", "reason": "work",
            "until": (NOW + timedelta(hours=2)).isoformat()}), "paused"),
    }  # fmt: skip
    return clock, *acts[what]


def _nothing_sent(env, kind, why):
    assert env.rows("change_started") == [] and len(env.rows("safety_net")) == 1
    (ch,) = env.rows(kind)
    assert ch.payload["outcome"] == "did_not_run" and ch.payload["refused_before_write"] is True
    assert why in ch.payload["refused"]


@pytest.mark.parametrize("what", ["window", "kill", "pause"])
def test_risky_apt_change_is_refused_after_a_slow_net(mk, what):
    """decisions 0029, 0033, 0034, 0048 (2026-12-22): nothing is installed; the recorded net
    has no change_started, so prune removes it."""
    env = mk(_apt_doc(hv="snapshot"))
    clock, during, why = _case(env, what)
    apt, hv = NetApt([_risky("examplesvc")]), Hv(SlowBackend(during))
    rep = env.run(apt=apt.fns(), net=hv.fns(), secrets_dir=env.tmp / "secrets",
                  now=lambda: clock[0])  # fmt: skip
    r = _row(rep, "examplesvc")
    assert r.status == "did_not_run" and why in r.why and apt.applied == []
    _nothing_sent(env, "change_apt", why)


@pytest.mark.parametrize("what", ["window", "kill", "pause"])
def test_reboot_is_refused_after_a_slow_net(mk, what):
    """decisions 0029, 0033, 0034, 0048 (2026-12-22): the real reboot change sends nothing."""
    env = mk(_cfgdoc([_hostdoc("web1", 101, pre="snapshot")]))
    clock, during, why = _case(env, what)
    target = T("web1")  # answers the self-guard only: a reboot would fail its assert
    ticks = count(step=100.0)  # a change that did start would wait for a boot: not for real
    rep = env.run(reboot=RebootFns(facts=lambda r, **k: NEEDY, machine_id=lambda: MINE),
                  net=Hv(SlowBackend(during)).fns(), secrets_dir=env.tmp / "secrets",
                  make_runner=lambda h, k, kh: target, now=lambda: clock[0],
                  sleep=lambda s: None, clock=lambda: next(ticks))  # fmt: skip
    row = _reboot_rows(rep)["web1"]
    assert row.status == "did_not_run" and why in row.why
    _nothing_sent(env, "change_reboot", why)
