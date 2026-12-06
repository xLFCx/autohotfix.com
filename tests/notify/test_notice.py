# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The one-shot `notice` event: an apt mode change is announced once (decisions 0061, 0080 r1)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from autohotfix.config.model import Ntfy
from autohotfix.notify import deliver as d
from autohotfix.notify._notice_source import KIND, notices
from tests.notify._alert_fx import T0

A = Ntfy("a", "https://ntfy.example", "t", False, None)
B = Ntfy("b", "https://ntfy.example", "t", False, None)
HOSTS = ("web1", "web2")


@pytest.fixture(autouse=True)
def _fixed_clock(clock):
    """Every ledger row is written at T0 (the notice window is measured from it)."""
    return clock


def notes(store, now=T0, hosts=HOSTS):
    return notices(store, hosts, now)


def mode(store, watch, host="web1", why="r"):
    return store.ledger_append(KIND, host, {"host": host, "watch": watch, "why": why})


def pass_(store, chans=(A,)):
    """One pass: what is due, each send recorded as accepted."""
    to, _ = d.due(store, chans, {}, T0, covered=frozenset(), notices=notes(store))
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
    assert notes(store) == [] and pass_(store) == []


def test_flip_back_two_notices(store):
    mode(store, False)
    a = mode(store, True)
    b = mode(store, False)
    got = notes(store)
    assert [n.key for n in got] == [f"notice/{a}", f"notice/{b}"]
    assert [n.title.rsplit(" ", 1)[1] for n in got] == ["on", "off"]
    assert [s.key for s in pass_(store)] == [f"notice/{a}", f"notice/{b}"]


def test_failed_notice_retried_next_pass(store):
    mode(store, False)
    n = mode(store, True)
    (s,) = d.due(store, (A,), {}, T0, covered=frozenset(), notices=notes(store))[0]
    d.record(store, s, False, "http 500")
    again = pass_(store)
    assert [x.key for x in again] == [f"notice/{n}"]


def test_each_channel_gets_it_once(store):
    mode(store, False)
    n = mode(store, True)
    to, _ = d.due(store, (A, B), {}, T0, covered=frozenset(), notices=notes(store))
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


def test_each_channel_gets_it_once_without_a_source_filter(store):
    """M2: the source no longer filters on sent rows; `deliver` alone keeps it once per
    channel: after both channels have it, the source still returns it and nothing is due."""
    mode(store, False)
    n = mode(store, True)
    assert [s.channel for s in pass_(store, (A, B))] == ["a", "b"]
    assert [x.key for x in notes(store)] == [f"notice/{n}"]  # still a notice ...
    assert pass_(store, (A, B)) == []  # ... but due on no channel


def test_an_old_change_is_not_sent_to_a_new_channel(store, clock):
    """M2: a channel added 10 days after a mode change does not get it (7-day window)."""
    mode(store, False)
    mode(store, True)
    pass_(store)  # channel a had it
    later = T0 + timedelta(days=10)
    to, _ = d.due(store, (A, B), {}, later, covered=frozenset(), notices=notes(store, later))
    assert to == []
    assert [n.key for n in notes(store, T0 + timedelta(days=6))] != []  # inside the window


def test_a_removed_host_sends_nothing(store):
    """M2: a host no longer in the live config gets no notice."""
    mode(store, False, host="gone1")
    mode(store, True, host="gone1")
    assert notes(store) == [] and pass_(store) == []
    assert [n.title for n in notes(store, hosts=("gone1",))] == [
        "apt mode gone1: unattended-upgrades is now on"
    ]
