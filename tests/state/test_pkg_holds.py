# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Package holds in the ledger (decision 0081 r4)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from autohotfix.state import pkg_holds as ph
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import Store

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.db")
    yield s
    s.close()


def _set(store, until_dt, host="web1", tree="/srv/app", package="foo", **kw):
    p = {
        "tree": tree,
        "package": package,
        "by": "op",
        "reason": "why",
        "until": until_dt.isoformat(),
    }
    return store.ledger_append(ph.SET, host, p | kw)


def _kinds(store):
    return [r.kind for r in store.ledger(kinds=frozenset({ph.SET, ph.RELEASE, ph.EXPIRED}))]


def test_open_until_then_ignored(store):
    _set(store, NOW + timedelta(days=1))
    k = ("web1", "/srv/app", "foo")
    assert set(ph.open_pkg_holds(store, NOW)) == {k}
    assert ph.open_pkg_holds(store, NOW)[k].by == "op"


def test_expired_ignored(store):
    until = NOW + timedelta(days=1)
    _set(store, until)
    assert ph.open_pkg_holds(store, until) == {}
    assert ph.open_pkg_holds(store, until + timedelta(seconds=1)) == {}


def test_release_closes_and_renewal_reopens(store):
    _set(store, NOW + timedelta(days=1))
    store.ledger_append(
        ph.RELEASE, "web1", {"tree": "/srv/app", "package": "foo", "by": "op", "reason": "r"}
    )
    assert ph.open_pkg_holds(store, NOW) == {}
    _set(store, NOW + timedelta(days=2))
    assert len(ph.open_pkg_holds(store, NOW)) == 1


def test_expired_written_once(store):
    until = NOW + timedelta(days=1)
    _set(store, until)
    later = until + timedelta(hours=1)
    assert [h.package for h in ph.expire(store, later)] == ["foo"]
    assert ph.expire(store, later) == []
    assert ph.expire(store, later + timedelta(days=1)) == []
    assert _kinds(store) == [ph.SET, ph.EXPIRED]


def test_expire_skips_open_and_released(store):
    _set(store, NOW + timedelta(days=5), package="open")
    _set(store, NOW + timedelta(days=1), package="rel")
    store.ledger_append(
        ph.RELEASE, "web1", {"tree": "/srv/app", "package": "rel", "by": "o", "reason": "r"}
    )
    assert ph.expire(store, NOW + timedelta(days=2)) == []
    assert _kinds(store).count(ph.EXPIRED) == 0


def test_renewed_after_expiry_expires_again(store):
    _set(store, NOW + timedelta(days=1))
    ph.expire(store, NOW + timedelta(days=2))
    _set(store, NOW + timedelta(days=3))
    assert ph.expire(store, NOW + timedelta(days=4))
    assert _kinds(store).count(ph.EXPIRED) == 2


@pytest.mark.parametrize(
    "edit",
    [
        {"package": ""},
        {"tree": 5},
        {"by": " "},
        {"until": "tomorrow"},
        {"until": "2026-12-07T00:00:00"},
    ],
)
def test_bad_row_raises_unreadable(store, edit):
    _set(store, NOW + timedelta(days=1), **edit)
    with pytest.raises(ControlUnreadable):
        ph.open_pkg_holds(store, NOW)
    with pytest.raises(ControlUnreadable):
        ph.expire(store, NOW)


def test_row_without_host_raises_unreadable(store):
    store.ledger_append(
        ph.SET,
        None,
        {"tree": "t", "package": "p", "by": "o", "reason": "r", "until": NOW.isoformat()},
    )
    with pytest.raises(ControlUnreadable):
        ph.open_pkg_holds(store, NOW)


def test_names_normalized():
    assert ph.normalize("pip", "Foo_Bar.baz") == "foo-bar-baz"
    assert ph.normalize("pip", "Foo_Bar") == ph.normalize("pip", "foo-bar")
    assert ph.normalize("npm", "@Scope/Pkg_x") == "@scope/pkg_x"
    assert ph.normalize("apt", "LibFoo") == "libfoo"


def test_naive_now_refused(store):
    with pytest.raises(ValueError):
        ph.open_pkg_holds(store, datetime(2026, 12, 6))
