# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""Host holds in the ledger (decision 0026).

A hold is opened by a `host_hold` row, by any change row (a kind starting with `change_`,
e.g. `change_pip`) whose payload says `host_hold: true`, or by a `change_started` row that no
LATER change result row (any other `change_*` kind) with the same host and tag follows. The
second kind is a backstop for when the `host_hold` append itself failed; the third is the
trace of a process that died while its change was writing (final review I5). A later
`host_hold_release` row for the same host closes it. "Later" is by ledger row id, never by
timestamp.

One release closes EVERY hold open on that host at that moment. This is intended: a release
is a person confirming the host as a whole is in a known state (decision 0011 records who
and why). `since`, `reason` and `tag` come from the first opening row after the host's last
release that is still open, except that when a start row and a real hold (a `host_hold` row,
or a change row with `host_hold: true`) are both open, `reason` and `tag` are the first real
hold's: it says why, the start only that a run stopped. Runs are refused while a host is held,
so later opening rows on the same host are the same incident, recorded twice.
"""

from __future__ import annotations

from dataclasses import dataclass

from autohotfix.state.store import RUN_SUMMARY, LedgerRow, Store

HOLD = "host_hold"
RELEASE = "host_hold_release"
CHANGE_PREFIX = "change_"
STARTED = "change_started"
IN_FLIGHT = "started and never finished"  # the reason text of an open start row


@dataclass(frozen=True)
class Hold:
    host: str
    since: str
    reason: str
    tag: str | None
    row_id: int


def _tag(p: dict) -> str | None:
    tag = p.get("tag")
    return tag if isinstance(tag, str) else None


def _opening(row: LedgerRow, p: dict) -> Hold | None:
    if row.kind == HOLD:
        reason = p.get("reason")
    elif row.kind == STARTED:
        reason = f"change {_tag(p)} {IN_FLIGHT} (process stopped?)"
    elif row.kind.startswith(CHANGE_PREFIX) and p.get("host_hold") is True:
        reason = p.get("hold_reason")
    else:
        return None
    return Hold(
        str(row.host_id),
        row.at,
        reason if isinstance(reason, str) and reason else "reason missing",
        _tag(p),
        row.id,
    )


def open_holds(store: Store) -> dict[str, Hold]:
    """host id -> its open hold, in the order the holds were opened."""
    open_: dict[str, list[tuple[bool, Hold]]] = {}  # host -> [(is a start, hold)]
    # ordered by id; a run_summary has no host_id, so it is skipped below anyway (B6)
    for row in store.ledger(not_kinds=(RUN_SUMMARY,)):
        if row.host_id is None:
            continue
        if row.kind == RELEASE:
            open_.pop(row.host_id, None)
            continue
        p = row.payload if isinstance(row.payload, dict) else {}
        if row.kind.startswith(CHANGE_PREFIX) and row.kind != STARTED:
            # a change result row closes the start of the same run (host + tag)
            tag = _tag(p)
            held = open_.get(row.host_id, [])
            held[:] = [(st, h) for st, h in held if not (st and h.tag == tag)]
        hold = _opening(row, p)
        if hold is not None:
            open_.setdefault(row.host_id, []).append((row.kind == STARTED, hold))
    first = {host: _report(held) for host, held in open_.items() if held}
    return dict(sorted(first.items(), key=lambda kv: kv[1].row_id))


def _report(held: list[tuple[bool, Hold]]) -> Hold:
    """The first opening row, but with the reason (and tag) of the first open hold that is
    not a start row when there is one: a start only says a run stopped, a hold says why."""
    first = held[0][1]
    why = next((h for st, h in held if not st), first)
    return Hold(first.host, first.since, why.reason, why.tag, first.row_id)
