# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from autohotfix.config.model import Windows
from autohotfix.config.window import in_window, next_window_start, window_opened

LA = ZoneInfo("America/Los_Angeles")
TZ = "America/Los_Angeles"


def w(deploy=(), reboot=()):
    return Windows(deploy=tuple(deploy), reboot=tuple(reboot), tz=TZ)


def at(y, mo, d, h, mi, fold=0):
    return datetime(y, mo, d, h, mi, tzinfo=LA, fold=fold)


def test_simple_window():
    ws = w([("01:00", "05:00")])
    assert in_window(ws, "deploy", at(2026, 6, 1, 2, 0))
    assert not in_window(ws, "deploy", at(2026, 6, 1, 5, 0))
    assert not in_window(ws, "deploy", at(2026, 6, 1, 0, 59))
    assert in_window(ws, "deploy", at(2026, 6, 1, 1, 0))


def test_cross_midnight():
    ws = w([("22:00", "04:00")])
    assert in_window(ws, "deploy", at(2026, 6, 1, 23, 30))
    assert in_window(ws, "deploy", at(2026, 6, 1, 1, 0))
    assert not in_window(ws, "deploy", at(2026, 6, 1, 4, 0))
    assert not in_window(ws, "deploy", at(2026, 6, 1, 12, 0))


def test_empty_means_never():
    ws = w()
    assert not in_window(ws, "deploy", at(2026, 6, 1, 2, 0))
    assert next_window_start(ws, "reboot", at(2026, 6, 1, 2, 0)) is None


def test_kinds_are_independent():
    ws = w(deploy=[("01:00", "05:00")], reboot=[("20:00", "21:00")])
    assert in_window(ws, "deploy", at(2026, 6, 1, 2, 0))
    assert not in_window(ws, "reboot", at(2026, 6, 1, 2, 0))
    assert in_window(ws, "reboot", at(2026, 6, 1, 20, 30))


def test_other_tz_now_is_converted():
    ws = w([("01:00", "05:00")])
    utc = ZoneInfo("UTC")
    # 09:00 UTC in June = 02:00 PDT
    assert in_window(ws, "deploy", datetime(2026, 6, 1, 9, 0, tzinfo=utc))
    assert not in_window(ws, "deploy", datetime(2026, 6, 1, 2, 0, tzinfo=utc))


def test_dst_fall_back():
    ws = w([("01:00", "02:00")])
    first = at(2026, 11, 1, 1, 30, fold=0)  # PDT
    second = at(2026, 11, 1, 1, 30, fold=1)  # PST
    assert first.utcoffset() != second.utcoffset()
    assert in_window(ws, "deploy", first)
    assert in_window(ws, "deploy", second)
    nxt = next_window_start(ws, "deploy", at(2026, 11, 1, 0, 0))
    assert nxt == first.replace(hour=1, minute=0)
    assert nxt.utcoffset() == first.utcoffset()  # PDT, the first occurrence


def test_dst_spring_forward():
    ws = w([("02:00", "03:00")])
    nxt = next_window_start(ws, "deploy", at(2026, 3, 8, 0, 0))
    assert nxt is not None
    assert (nxt.hour, nxt.minute) == (3, 0)
    assert nxt.utcoffset().total_seconds() == -7 * 3600  # PDT
    assert not in_window(ws, "deploy", nxt)


def test_next_start_after_now_and_next_day():
    ws = w([("01:00", "05:00")])
    assert next_window_start(ws, "deploy", at(2026, 6, 1, 2, 0)) == at(2026, 6, 2, 1, 0)
    assert next_window_start(ws, "deploy", at(2026, 6, 1, 0, 30)) == at(2026, 6, 1, 1, 0)


def test_next_start_cross_midnight_and_tz():
    ws = w([("22:00", "04:00")])
    nxt = next_window_start(ws, "deploy", at(2026, 6, 1, 23, 0))
    assert nxt == at(2026, 6, 2, 22, 0)
    assert nxt.tzinfo == LA


def test_naive_now_raises():
    ws = w([("01:00", "05:00")])
    with pytest.raises(ValueError):
        in_window(ws, "deploy", datetime(2026, 6, 1, 2, 0))
    with pytest.raises(ValueError):
        next_window_start(ws, "deploy", datetime(2026, 6, 1, 2, 0))


def test_unknown_kind_raises():
    with pytest.raises(ValueError):
        in_window(w([("01:00", "05:00")]), "bogus", at(2026, 6, 1, 2, 0))  # type: ignore[arg-type]


def test_multiple_windows():
    ws = w([("01:00", "02:00"), ("13:00", "14:00")])
    assert in_window(ws, "deploy", at(2026, 6, 1, 13, 30))
    assert not in_window(ws, "deploy", at(2026, 6, 1, 7, 0))
    assert next_window_start(ws, "deploy", at(2026, 6, 1, 7, 0)) == at(2026, 6, 1, 13, 0)


def ts(d):
    return d.timestamp()


def test_fall_back_now_in_second_hour_result_is_after_now():
    ws = w([("01:45", "03:00")])
    now = at(2026, 11, 1, 1, 30, fold=1)  # 01:30 PST, 09:30 UTC
    nxt = next_window_start(ws, "deploy", now)
    assert ts(nxt) > ts(now)
    assert ts(nxt) == ts(at(2026, 11, 2, 1, 45))


def test_spring_gap_start_maps_to_transition_instant():
    for span in (("02:30", "03:15"), ("02:30", "04:00")):
        ws = w([span])
        nxt = next_window_start(ws, "deploy", at(2026, 3, 8, 0, 0))
        assert ts(nxt) == ts(datetime(2026, 3, 8, 10, 0, tzinfo=ZoneInfo("UTC")))
        assert (nxt.hour, nxt.minute) == (3, 0)
        assert in_window(ws, "deploy", nxt)


def test_lord_howe_half_hour_gap():
    tz = ZoneInfo("Australia/Lord_Howe")
    ws = Windows(deploy=(("02:10", "03:00"),), reboot=(), tz="Australia/Lord_Howe")
    now = datetime(2026, 10, 4, 0, 0, tzinfo=tz)  # DST starts 02:00 -> 02:30
    nxt = next_window_start(ws, "deploy", now)
    assert (nxt.hour, nxt.minute) == (2, 30)
    assert in_window(ws, "deploy", nxt)
    assert ts(nxt) > ts(now)


def test_next_start_strictly_after_and_tz_independent_across_transitions():
    utc = ZoneInfo("UTC")
    wins = [
        [("01:45", "03:00")],
        [("02:30", "03:15")],
        [("01:00", "02:00"), ("22:00", "04:00")],
    ]
    for span in wins:
        ws = w(span)
        for start in (
            datetime(2026, 3, 7, 12, 0, tzinfo=utc),
            datetime(2026, 10, 31, 12, 0, tzinfo=utc),
        ):
            for i in range(48 * 4):
                now_utc = start + timedelta(minutes=15 * i)
                a = next_window_start(ws, "deploy", now_utc)
                b = next_window_start(ws, "deploy", now_utc.astimezone(LA))
                assert ts(a) > ts(now_utc)
                assert ts(a) == ts(b)


def test_window_opened_is_the_start_of_the_window_now_is_in():
    """R3: the instant the deploy window containing ``now`` opened; None outside it."""
    ws = w([("01:00", "05:00")])
    assert window_opened(ws, "deploy", at(2026, 6, 1, 2, 0)) == at(2026, 6, 1, 1, 0)
    assert window_opened(ws, "deploy", at(2026, 6, 1, 1, 0)) == at(2026, 6, 1, 1, 0)
    assert window_opened(ws, "deploy", at(2026, 6, 1, 5, 0)) is None
    assert window_opened(w(), "deploy", at(2026, 6, 1, 2, 0)) is None


def test_window_opened_cross_midnight_belongs_to_its_start_date():
    """R3: at 01:00 inside ["22:00","04:00"] the window opened yesterday at 22:00."""
    ws = w([("22:00", "04:00")])
    assert window_opened(ws, "deploy", at(2026, 6, 2, 1, 0)) == at(2026, 6, 1, 22, 0)
    assert window_opened(ws, "deploy", at(2026, 6, 1, 23, 0)) == at(2026, 6, 1, 22, 0)


def test_window_opened_overlapping_windows_takes_the_latest_opening():
    """R3: each opening counts: inside two windows, the later start."""
    ws = w([("01:00", "05:00"), ("03:00", "04:00")])
    assert window_opened(ws, "deploy", at(2026, 6, 1, 3, 30)) == at(2026, 6, 1, 3, 0)
    assert window_opened(ws, "deploy", at(2026, 6, 1, 4, 30)) == at(2026, 6, 1, 1, 0)


def test_window_opened_spring_gap_start_maps_to_the_transition():
    """R3: a start inside the spring-forward gap opened at the transition instant."""
    ws = w([("02:30", "05:00")])
    got = window_opened(ws, "deploy", at(2026, 3, 8, 4, 0))
    assert got == next_window_start(ws, "deploy", at(2026, 3, 7, 12, 0))
