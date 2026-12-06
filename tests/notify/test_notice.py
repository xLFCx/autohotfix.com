# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The one-shot `notice` event: an apt mode change is announced once (decisions 0061, 0080 r1)."""

from __future__ import annotations

from autohotfix.config.model import Ntfy
from autohotfix.notify import deliver as d
from autohotfix.notify._notice_source import KIND, notices
from tests.notify._alert_fx import T0

A = Ntfy("a", "https://ntfy.example", "t", False, None)
B = Ntfy("b", "https://ntfy.example", "t", False, None)


def mode(store, watch, host="web1", why="r"):
    return store.ledger_append(KIND, host, {"host": host, "watch": watch, "why": why})


def pass_(store, chans=(A,)):
    """One pass: what is due, each send recorded as accepted."""
    to, _ = d.due(
        store, chans, {}, T0, covered=frozenset(), notices=notices(store, [c.name for c in chans])
    )
    for s in to:
        d.record(store, s, True, "")
    return to


def test_notice_sent_once(store):
    mode(store, False)
    second = mode(store, True)
    first = pass_(store)
    assert [(s.event, s.key, s.priority) for s in first] == [
        ("notice", f"notice/{second}", "default")
    ]
    assert first[0].title == "apt mode web1: unattended-upgrades is now on"
    assert pass_(store) == []  # recorded: never repeated, never RECOVERED


def test_first_mode_no_notice(store):
    mode(store, True)
    mode(store, False, host="web2")  # another host's first read is not a change either
    assert notices(store) == [] and pass_(store) == []


def test_flip_back_two_notices(store):
    mode(store, False)
    a = mode(store, True)
    b = mode(store, False)
    got = notices(store)
    assert [n.key for n in got] == [f"notice/{a}", f"notice/{b}"]
    assert [n.title.rsplit(" ", 1)[1] for n in got] == ["on", "off"]
    assert [s.key for s in pass_(store)] == [f"notice/{a}", f"notice/{b}"]


def test_failed_notice_retried_next_pass(store):
    mode(store, False)
    n = mode(store, True)
    (s,) = d.due(store, (A,), {}, T0, covered=frozenset(), notices=notices(store))[0]
    d.record(store, s, False, "http 500")
    again = pass_(store)
    assert [x.key for x in again] == [f"notice/{n}"]


def test_each_channel_gets_it_once(store):
    mode(store, False)
    n = mode(store, True)
    to, _ = d.due(store, (A, B), {}, T0, covered=frozenset(), notices=notices(store, ["a", "b"]))
    assert [(s.channel, s.key) for s in to] == [("a", f"notice/{n}"), ("b", f"notice/{n}")]
    d.record(store, to[0], True, "")  # b failed
    again = pass_(store, (A, B))
    assert [(s.channel, s.key) for s in again] == [("b", f"notice/{n}")]


def test_notice_never_recovered_and_alerts_unchanged(store):
    mode(store, False)
    mode(store, True)
    pass_(store)
    to, _ = d.due(store, (A,), {}, T0, covered=frozenset())
    assert to == []
