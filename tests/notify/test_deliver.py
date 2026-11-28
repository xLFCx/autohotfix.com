# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""What is due per channel and the record of what was sent (decision 0063)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from autohotfix.config.model import Ntfy
from autohotfix.notify import Alert
from autohotfix.notify import deliver as d
from autohotfix.notify.alerts import UNKNOWN_SINCE
from autohotfix.state import store as store_mod
from tests.notify._alert_fx import T0, at

A = Ntfy("a", "https://ntfy.example", "t", False, None)
B = Ntfy("b", "https://ntfy.example", "t", False, None)


def al(key="k1", since="2026-11-24T00:00:00.000000+00:00", title=None):
    return Alert(key, title or f"autohotfix: {key}", "body", since, "high")


def one(alerts, store, now, chans=(A,)):
    return d.due(store, chans, {a.key: a for a in alerts}, now, covered=frozenset())


def send(store, clock, s, minutes, accepted=True, why="HTTP 500"):
    at(clock, minutes)
    d.record(store, s, accepted, why)


def test_first_alert_due(store):
    """decision 0063: an open alert with no event on the channel is sent."""
    to, de = one([al()], store, T0)
    assert [(s.channel, s.key, s.event) for s in to] == [("a", "k1", "alert")] and de == []


def test_no_repeat_inside_23h(store, clock):
    """decision 0063: no repeat before 23 h."""
    s = one([al()], store, T0)[0][0]
    send(store, clock, s, 0)
    assert one([al()], store, T0 + timedelta(hours=22, minutes=59))[0] == []


def test_repeat_at_23h(store, clock):
    """decision 0063: a repeat at 23 h keeps the title."""
    s = one([al()], store, T0)[0][0]
    send(store, clock, s, 0)
    to, _ = one([al()], store, T0 + timedelta(hours=23))
    assert [(x.event, x.title) for x in to] == [("alert", s.title)]


def test_recovered_after_clear(store, clock):
    """decision 0063: a cleared key gets RECOVERED titled <title>: RECOVERED."""
    s = one([al()], store, T0)[0][0]
    send(store, clock, s, 0)
    now = T0 + timedelta(hours=1)
    to, _ = one([], store, now)
    assert len(to) == 1 and to[0].event == "recovered"
    assert to[0].title == "autohotfix: k1: RECOVERED"
    assert to[0].body == f"cleared at {now.isoformat(timespec='seconds')}; was: autohotfix: k1"
    send(store, clock, to[0], 61)
    assert one([], store, now + timedelta(hours=1))[0] == []


def test_no_recovered_without_alert(store):
    """decision 0063: nothing was alerted, so nothing recovers."""
    assert one([], store, T0) == ([], [])


def test_reopened_key_alerts_at_once(store, clock):
    """decision 0063: last event recovered, key open again: alert now."""
    s = one([al()], store, T0)[0][0]
    send(store, clock, s, 0)
    r = one([], store, T0 + timedelta(minutes=5))[0][0]
    send(store, clock, r, 5)
    to, _ = one([al()], store, T0 + timedelta(minutes=10))
    assert [x.event for x in to] == ["alert"]


def test_repeat_counts_from_accepted_send(store, clock):
    """decision 0063 r2: a failed send never moves the window."""
    s = one([al()], store, T0)[0][0]
    send(store, clock, s, 0, accepted=False)
    send(store, clock, s, 60)
    assert one([al()], store, T0 + timedelta(hours=23, minutes=30))[0] == []
    assert len(one([al()], store, T0 + timedelta(hours=24))[0]) == 1


def test_failed_send_due_next_pass(store, clock):
    """decision 0063 r2: a failed first alert is due again; payload carries why only."""
    s = one([al()], store, T0)[0][0]
    send(store, clock, s, 0, accepted=False, why="HTTP 503")
    row = store.ledger()[-1]
    assert row.kind == d.FAILED and row.host_id is None
    assert row.payload == {"key": "k1", "channel": "a", "event": "alert", "why": "HTTP 503"}
    assert len(one([al()], store, T0 + timedelta(minutes=15))[0]) == 1


def test_sent_payload_exact(store, clock):
    """decision 0063 r2: notify_sent payload is {key, channel, event, title}."""
    s = one([al()], store, T0)[0][0]
    send(store, clock, s, 0)
    row = store.ledger()[-1]
    assert row.kind == d.SENT
    assert row.payload == {"key": "k1", "channel": "a", "event": "alert", "title": s.title}


def test_cap_defers_rest_to_next_pass(store, clock):
    """decision 0063 r3: 25 alerts send 20 and defer 5, the next pass sends the 5."""
    alerts = [al(f"k{i:02d}", f"2026-11-24T00:{i:02d}:00+00:00") for i in range(25)]
    to, de = one(alerts, store, T0)
    assert (len(to), len(de)) == (20, 5)
    assert [s.key for s in de] == [f"k{i:02d}" for i in range(20, 25)]
    for s in to:
        send(store, clock, s, 0)
    to2, de2 = one(alerts, store, T0 + timedelta(minutes=15))
    assert [s.key for s in to2] == [s.key for s in de] and de2 == []


def test_order_alerts_oldest_first_then_recovered(store, clock):
    """decision 0063 r3: unknown since first, then oldest, then key; recovered last."""
    old = one([al("gone")], store, T0)[0][0]
    send(store, clock, old, 0)
    alerts = [
        al("c", "2026-11-24T05:00:00+00:00"),
        al("b", "2026-11-24T01:00:00+00:00"),
        al("a", "2026-11-24T01:00:00+00:00"),
        al("z", UNKNOWN_SINCE),
    ]
    to, _ = one(alerts, store, T0 + timedelta(hours=1))
    assert [(s.key, s.event) for s in to] == [
        ("z", "alert"),
        ("a", "alert"),
        ("b", "alert"),
        ("c", "alert"),
        ("gone", "recovered"),
    ]


def test_cap_keeps_recovered_behind_alerts(store, clock):
    """decision 0063 r3: recovered never displaces an alert under the cap."""
    s = one([al("gone")], store, T0)[0][0]
    send(store, clock, s, 0)
    alerts = [al(f"k{i:02d}") for i in range(20)]
    to, de = one(alerts, store, T0 + timedelta(hours=1))
    assert all(x.event == "alert" for x in to) and [x.key for x in de] == ["gone"]


def test_removed_channel_gets_nothing(store, clock):
    """decision 0063 r6: a channel no longer configured is never sent to."""
    s = one([al()], store, T0, (A, B))[0]
    assert {x.channel for x in s} == {"a", "b"}
    send(store, clock, s[1], 0)
    assert one([], store, T0 + timedelta(hours=1), (A,)) == ([], [])


def test_renamed_channel_gets_open_alerts(store, clock):
    """decision 0063 r6: a renamed channel is new: open alerts go out on it."""
    s = one([al()], store, T0)[0][0]
    send(store, clock, s, 0)
    to, _ = one([al()], store, T0 + timedelta(hours=1), (B,))
    assert [(x.channel, x.event) for x in to] == [("b", "alert")]


def test_per_channel_independent(store, clock):
    """decision 0063: one channel failing does not change another's due set."""
    to = one([al()], store, T0, (A, B))[0]
    send(store, clock, to[0], 0, accepted=False)
    send(store, clock, to[1], 0)
    now = T0 + timedelta(minutes=15)
    assert [x.channel for x in one([al()], store, now, (A, B))[0]] == ["a"]


def test_due_requires_covered_keyword(store):
    """decision 0061: `covered` has no default and is keyword-only, so no caller forgets it."""
    with pytest.raises(TypeError):
        d.due(store, (A,), {}, T0)
    with pytest.raises(TypeError):
        d.due(store, (A,), {}, T0, frozenset())


def test_failed_recovered_is_retried_next_pass(store, clock):
    """decision 0063 r2: a RECOVERED send that fails is due again next pass; once accepted,
    nothing more is sent."""
    s = one([al()], store, T0)[0][0]
    send(store, clock, s, 0)
    now = T0 + timedelta(hours=1)
    (r,) = one([], store, now)[0]
    assert r.event == "recovered"
    send(store, clock, r, 60, accepted=False, why="HTTP 503")
    (r2,) = one([], store, now + timedelta(minutes=15))[0]
    assert (r2.key, r2.event, r2.title) == (r.key, "recovered", r.title)
    send(store, clock, r2, 75)
    assert one([], store, now + timedelta(minutes=30)) == ([], [])


def test_unparseable_sent_at_is_due(store, monkeypatch):
    """decision 0063: a notify_sent row whose ledger time does not parse makes the alert due
    now (too often, never silent)."""
    s = one([al()], store, T0)[0][0]
    monkeypatch.setattr(store_mod, "_now", lambda: "not-a-time")
    d.record(store, s, True, "")
    assert store.ledger()[-1].at == "not-a-time"
    to, _ = one([al()], store, T0 + timedelta(minutes=1))
    assert [(x.key, x.event) for x in to] == [("k1", "alert")]
