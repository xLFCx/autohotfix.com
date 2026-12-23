# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""apply_apt: a refused safety net sends nothing (decision 0048)."""

from autohotfix.apt.apply import WriteRefused, apply_apt
from autohotfix.target.runner import FakeRunner
from tests.apt._helpers import fetched, query, row, snap, step, ver
from tests.apt.test_apply import closure


def _script():
    return [
        step(query("examplepkg"), ver("examplepkg", "1.0-1")),
        fetched([row()]),
        snap(),
        closure(),
    ]


def test_write_refused_in_on_write_start_sends_nothing():
    """decision 0048: the script ends at the prechecks; any further call fails the test."""

    def refuse():
        raise WriteRefused("not enough space on local-zfs")

    r = FakeRunner(_script())
    out = apply_apt(r, [row()], "t", refuse)
    r.assert_done()
    assert (out.outcome, out.all_checks_ran) == ("did_not_run", True)
    assert not out.write_sent and not out.install_sent
    assert out.steps[-1].name == "safety net" and not out.steps[-1].ok
    assert out.steps[-1].detail == "not enough space on local-zfs"
    assert len(r.calls) == 4


def test_other_exception_keeps_write_start_behaviour():
    def boom():
        raise RuntimeError("x")

    r = FakeRunner(_script())
    out = apply_apt(r, [row()], "t", boom)
    assert (out.outcome, out.all_checks_ran) == ("did_not_run", False)
    assert out.steps[-1].name == "write start" and not out.write_sent
