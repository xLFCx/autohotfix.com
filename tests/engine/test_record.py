# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The run's ledger rows: same kinds and payloads as the CLI wrote before they moved."""

from __future__ import annotations

from autohotfix.engine.record import record_hold, record_result, record_start
from autohotfix.state.store import Store


class _Failing:
    def __init__(self, fails):
        self.fails = fails
        self.rows = []

    def ledger_append(self, kind, host_id, payload):
        if self.fails:
            self.fails -= 1
            raise OSError("database is locked")
        self.rows.append((kind, host_id, payload))
        return len(self.rows)

    def close(self):
        pass


def _rows(path):
    s = Store(path)
    try:
        return [(r.kind, r.host_id, r.payload) for r in s.ledger()]
    finally:
        s.close()


def test_rows_have_the_plan4_kinds_and_payloads(tmp_path):
    s = Store(tmp_path / "s.db")
    record_start(s, "web1", "t1", "/srv/app", "pip", {"allow_new": None})
    rid = record_result(s, "change_pip", "web1", {"outcome": "passed"})
    assert record_hold(lambda: s, "web1", {"host": "web1", "tag": "t1", "reason": "r"})
    assert rid > 0
    assert _rows(tmp_path / "s.db") == [
        (
            "change_started",
            "web1",
            {
                "host": "web1",
                "tag": "t1",
                "tree": "/srv/app",
                "lane": "pip",
                "waivers": {"allow_new": None},
            },
        ),
        ("change_pip", "web1", {"outcome": "passed"}),
        ("host_hold", "web1", {"host": "web1", "tag": "t1", "reason": "r"}),
    ]


def test_record_start_raises_when_it_cannot_append():
    try:
        record_start(_Failing(1), "web1", "t", "/x", "pip", {})
    except OSError:
        return
    raise AssertionError("must raise")


def test_hold_retries_three_times_half_a_second_apart(capsys):
    slept = []
    st = _Failing(2)
    assert record_hold(lambda: st, "web1", {"reason": "r"}, slept.append) is True
    assert slept == [0.5, 0.5] and st.rows[0][0] == "host_hold"
    st = _Failing(3)
    assert record_hold(lambda: st, "web1", {"reason": "r"}, slept.append) is False
    assert "HOST HOLD NOT RECORDED" in capsys.readouterr().err


def test_hold_retries_across_store_open(tmp_path, capsys):
    path = tmp_path / "s.db"
    Store(path).close()
    calls, slept = [], []

    def opener(fails):
        def open_store():
            calls.append(1)
            if len(calls) <= fails:
                raise OSError("database is locked")
            return Store(path)

        return open_store

    assert record_hold(opener(1), "web1", {"reason": "r"}, slept.append) is True
    assert slept == [0.5] and [k for k, *_ in _rows(path)] == ["host_hold"]
    calls.clear()
    assert record_hold(opener(3), "web1", {"reason": "r"}, slept.append) is False
    assert "HOST HOLD NOT RECORDED" in capsys.readouterr().err
    assert len(_rows(path)) == 1
