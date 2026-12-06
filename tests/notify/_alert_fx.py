# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Shared ledger writers for the alert tests (decision 0061); fixtures are in conftest."""

from __future__ import annotations

from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from autohotfix.engine import run as engine_run
from autohotfix.engine._run_host import host_row
from autohotfix.notify import Alert
from autohotfix.notify import alerts as al

T0 = datetime(2026, 11, 24, 0, 0, tzinfo=UTC)
CFG = SimpleNamespace(
    hosts=(SimpleNamespace(id="web1", trees=()), SimpleNamespace(id="web2", trees=()))
)


def at(clock, minutes: float) -> None:
    clock["now"] = T0 + timedelta(minutes=minutes)


def open_(store, minutes: float = 10.0) -> dict[str, Alert]:
    return al.open_alerts(store, CFG, T0 + timedelta(minutes=minutes))


def summary(store, rows=(), outcome="passed", reason="r", **controls):
    rows = [asdict(host_row(h, st, why)) for h, st, why in rows]
    p = {"outcome": outcome, "reason": reason, "kill_switch": None, "breaker": None} | controls
    store.ledger_append(engine_run.SUMMARY, None, p | {"rows": rows, "changes": []})


def failed_change(store, host="web1", tag="t1"):
    p = {"outcome": "failed", "all_checks_ran": True, "mode": "apply", "tag": tag}
    store.ledger_append("change_pip", host, p)


def ack(store, host="web1", tag="t1", **kw):
    store.ledger_append("needs_human_ack", host, {"tag": tag, "by": "op", "reason": "ok"} | kw)


def keys(store, minutes: float = 10.0) -> list[str]:
    return list(open_(store, minutes))
