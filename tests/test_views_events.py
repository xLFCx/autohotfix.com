# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Activity's event lines: one per ledger row, every kind the package writes (decision 0081 r1)."""

from __future__ import annotations

from autohotfix.state.store import LedgerRow
from autohotfix.views import events
from tests._ledger_kinds import written_kinds

# The call sites whose kind arrives as data, not as an argument: `_ledger_kinds._data_kinds`
# collects those kinds where the data is made (the plan's evidence, a payload's `_kind`).
VIA_DATA = frozenset({
    "autohotfix._cli_reboot: kind",  # for kind, payload in plan.evidence
    "autohotfix.engine._run_host: kind",  # the same evidence loop in the run
    "autohotfix.cli: payload.pop('_kind')",  # the CLI lane's payload carries its kind
})  # fmt: skip
AT = "2026-12-06T10:00:00.000000+00:00"


def _row(kind: str, host: str | None = "web1", payload: dict | None = None, rid: int = 7):
    return LedgerRow(rid, AT, kind, host, payload if payload is not None else {})


def test_every_ledger_kind_renders():
    """A new kind (or a new way of writing one) fails here until it has its own words: none is
    left to the plain fallback, none is dropped."""
    kinds, unresolved = written_kinds(VIA_DATA)
    assert not unresolved, unresolved
    assert len(kinds) > 40  # the walk found the writers (a positive control)
    assert {"pkg_hold_set", "pkg_hold_release", "pkg_hold_expired", "run_summary"} <= kinds
    for kind in sorted(kinds):
        concrete = kind.replace("*", "pip")
        assert events.known(concrete), f"{kind} has no words in views/events.py"
        line = events.event_line(_row(concrete, payload={"outcome": "passed"}))
        assert line is not None and line.source == "events" and line.text, kind
        assert line.at == AT


def test_run_summary_links_the_run():
    line = events.event_line(_row("run_summary", None, {"outcome": "did_not_run",
                                                         "reason": "kill switch"}, rid=42))  # fmt: skip
    assert line is not None
    assert line.text.startswith("run 42: did_not_run")
    assert "kill switch" in line.text
    assert line.link == "/runs/42"


def test_host_row_links_the_host():
    line = events.event_line(_row("host_pause", "web1", {"by": "op", "reason": "maint"}))
    assert line is not None and line.link == "/hosts/web1"
    assert "web1" in line.text and "op" in line.text and "maint" in line.text


def test_host_link_only_for_a_valid_id():
    line = events.event_line(_row("host_pause", "../etc", {}))
    assert line is not None and line.link is None


def test_package_hold_words():
    p = {"tree": "/srv/app", "package": "requests", "by": "op", "reason": "bug",
         "until": "2026-12-10T00:00:00+00:00"}  # fmt: skip
    for kind, words in (("pkg_hold_set", "package hold set"),
                        ("pkg_hold_release", "package hold released"),
                        ("pkg_hold_expired", "package hold expired")):  # fmt: skip
        line = events.event_line(_row(kind, "web1", p))
        assert line is not None and line.text.startswith(words)
        assert "requests" in line.text and "/srv/app" in line.text


def test_unknown_kind_plain_never_dropped():
    line = events.event_line(_row("something_new", None, {"secret": "x"}))
    assert line is not None and line.text == "something_new" and line.link is None


def test_lane_family_words():
    line = events.event_line(_row("change_npm", "web1", {"tag": "t1", "outcome": "passed"}))
    assert line is not None and line.text.startswith("change npm web1")
    assert "t1" in line.text and "passed" in line.text
    plan = events.event_line(_row("lane_pip_plan", "web1", {}))
    assert plan is not None and plan.text.startswith("plan pip web1")


def test_never_shows_an_address_field_or_a_nested_value():
    line = events.event_line(_row("host_imported", "web1", {"addr": "192.0.2.10",
                                                             "rows": [{"x": 1}]}))  # fmt: skip
    assert line is not None
    assert "192.0.2.10" not in line.text and "rows" not in line.text


def test_long_value_is_cut():
    line = events.event_line(_row("host_pause", "web1", {"reason": "x" * 5000}))
    assert line is not None and len(line.text) < 600


def test_malformed_payload_renders_its_kind():
    """A payload that is not a mapping (a list, null, a string) never raises: the row still shows
    as its words, with no field and no payload host (fix round 1, Important 1)."""
    for bad in ([1], None, "s"):
        for kind in ("host_pause", "run_summary", "something_new"):
            line = events.event_line(_row(kind, None, bad))  # type: ignore[arg-type]
            assert line is not None and line.source == "events", (kind, bad)
        assert events.event_line(_row("host_pause", None, bad)).text == "host paused"  # type: ignore[arg-type,union-attr]
        assert events.event_line(_row("run_summary", None, bad, rid=3)).text == (  # type: ignore[arg-type,union-attr]
            "run 3: no outcome recorded"
        )
