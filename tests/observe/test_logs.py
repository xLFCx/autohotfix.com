# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Access-log counter, appliance side (decision 0056 r4)."""

from autohotfix.observe import logs
from autohotfix.target.runner import FakeRunner, Result, TargetUnreachable

ARGV = ["sh", "-c", logs.SCRIPT, "sh"]


def _run(out, cursors=None, rc=0):
    r = FakeRunner([(ARGV, None, Result(rc, out.encode(), b"", False, False))])
    return r, logs.count(r, cursors or {})


def test_parses_counts_and_cursors():
    """decision 0056 r4: a first-seen file has a cursor and no count."""
    r, (sec, cur) = _run("5 100 3 a.log\n6 50 - b.log\n", {"a.log": (5, 40)})
    assert sec.ok and sec.data == {"a.log": 3}
    assert cur == {"a.log": (5, 100), "b.log": (6, 50)}
    assert r.calls[0].input == b"5 40 a.log\n" and r.calls[0].timeout == 20.0


def test_script_output_unparseable_fails_section():
    """decision 0056 r4: a bad line fails the section without quoting it."""
    _, (sec, cur) = _run("5 100 3 a.log\nSECRET text\n")
    assert not sec.ok and "SECRET" not in sec.why and cur == {}


def test_unreachable_and_rc_fail():
    """decision 0056 r8: did-not-run is a failed section."""
    r = FakeRunner([(ARGV, None, TargetUnreachable("web1.example", "down"))])
    assert not logs.count(r, {})[0].ok
    assert not _run("", rc=1)[1][0].ok


def test_unreadable_marker_fails_section_no_cursors():
    """decision 0056 r4: a marker line fails the section; no cursor advances."""
    _, (sec, cur) = _run("5 100 3 a.log\n! b.log\n", {"a.log": (5, 40)})
    assert not sec.ok and sec.why == "access log unreadable: b.log" and cur == {}
