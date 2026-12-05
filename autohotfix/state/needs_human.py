# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The needs-human list and the breaker, both derived from the ledger (decisions 0023-0025).

A needs-human result is a `change_*` row (`change_pip`, `change_npm`, `change_apt`,
`change_restart`) (never `change_started`) that applied (not a preview) and did not end `passed`
with every check run. A refusal before any write is `did_not_run`: it closes itself and never counts
(0024). A result stays open until a later `needs_human_ack` row names the same host and tag (0023).

Rows written here (payloads carry `by` and `reason` where a person acts):
- `needs_human_ack` {tag, by, reason}, host_id set.
- `breaker_tripped` {count, window_h}, host_id None; `breaker_resume` {by, reason}.

"Later" is by ledger row id. The breaker (0025) is tripped by a recorded `breaker_tripped`
row after the last resume, or by `needs_human` results since the last resume inside the last
`per_h` hours. Acked results still count: an ack closes the row, not the breaker. A control
row of the wrong shape raises `ControlUnreadable` (callers do not write); a change row whose
shape cannot prove success counts as needs-human, never as fine.

Decision 0047: a result whose row carries the marker ``refused_before_write: true`` (and does
not say an install or write was sent) is still needs-human, but the breaker does not count
it: the refusal came before anything was sent. Only that literal marker is read, never text.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from autohotfix.config.model import Config
from autohotfix.state.controls import ControlUnreadable, Flag, _text
from autohotfix.state.store import RUN_SUMMARY, LedgerRow, Store

ACK = "needs_human_ack"
TRIPPED = "breaker_tripped"
RESUME = "breaker_resume"
_CONTROLS = frozenset({ACK, TRIPPED, RESUME})


@dataclass(frozen=True)
class NeedsHuman:
    host: str
    tree: str
    tag: str
    at: str
    outcome: str
    all_checks_ran: bool
    row_id: int
    counts_toward_breaker: bool = True  # False only for a 0047 refusal before any write


def _is_result(r: LedgerRow) -> bool:
    return r.kind.startswith("change_") and r.kind != "change_started"


def _needs_human(r: LedgerRow, trees: dict[tuple[str, str], str]) -> NeedsHuman | None:
    p = r.payload
    outcome = p.get("outcome")
    if p.get("mode") == "preview" or outcome == "did_not_run":
        return None
    if outcome == "passed" and p.get("all_checks_ran") is True:
        return None
    tag = p.get("tag")
    tag = tag if isinstance(tag, str) and tag else f"row-{r.id}"
    tree = p.get("tree")
    if not isinstance(tree, str) or not tree:  # older rows: the start row names the tree
        tree = trees.get((str(r.host_id or ""), tag), "")
    return NeedsHuman(
        host=str(r.host_id or ""),
        tree=tree,
        tag=tag,
        at=r.at,
        outcome=outcome if isinstance(outcome, str) else "unknown",
        all_checks_ran=p.get("all_checks_ran") is True,
        row_id=r.id,
        counts_toward_breaker=not _before_write(p),
    )


def _before_write(p: dict) -> bool:
    """Decision 0047: the row's own marker, and nothing on it says a write was sent."""
    return (
        p.get("refused_before_write") is True
        and p.get("install_sent") is not True
        and p.get("write_sent") is not True
    )


def _validated(rows: list[LedgerRow]) -> list[LedgerRow]:
    for r in rows:
        if r.kind == ACK:
            _text(r, "tag")
            _text(r, "by")
            _text(r, "reason")
            if r.host_id is None:
                raise ControlUnreadable(r.id, "needs_human_ack without host_id")
        elif r.kind == RESUME:
            _text(r, "by")
            _text(r, "reason")
        elif r.kind == TRIPPED:
            for k in ("count", "window_h"):
                v = r.payload.get(k)
                if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                    raise ControlUnreadable(r.id, f"payload has no usable {k!r}")
    return rows


def _load(store: Store) -> tuple[list[LedgerRow], list[NeedsHuman]]:
    every = store.ledger(not_kinds=(RUN_SUMMARY,))  # change_* and controls, never summaries (B6)
    trees = {
        (str(r.host_id or ""), r.payload["tag"]): r.payload["tree"]
        for r in every
        if r.kind == "change_started"
        and isinstance(r.payload.get("tag"), str)
        and isinstance(r.payload.get("tree"), str)
    }
    rows = _validated([r for r in every if r.kind in _CONTROLS or _is_result(r)])
    results = [n for r in rows if _is_result(r) and (n := _needs_human(r, trees)) is not None]
    return rows, results


def open_needs_human(store: Store) -> list[NeedsHuman]:
    rows, results = _load(store)
    acks = [(r.id, r.host_id, r.payload["tag"]) for r in rows if r.kind == ACK]
    return [
        n
        for n in results
        if not any(i > n.row_id and h == n.host and t == n.tag for i, h, t in acks)
    ]


def _at(row_id: int, at: str) -> datetime:
    try:
        d = datetime.fromisoformat(at)
    except ValueError as e:
        raise ControlUnreadable(row_id, f"unparseable at {at!r}: {e}") from None
    return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)


def recorded_trip(store: Store) -> Flag | None:
    """The recorded `breaker_tripped` row after the last resume, if any (no thresholds)."""
    rows, _ = _load(store)
    flag: Flag | None = None
    for r in rows:
        if r.kind == TRIPPED and flag is None:
            flag = Flag(r.at, "breaker", _recorded_reason(r), r.id)
        elif r.kind == RESUME:
            flag = None
    return flag


def _recorded_reason(r: LedgerRow) -> str:
    try:
        return f"{r.payload['count']} needs-human results within {r.payload['window_h']} h"
    except (KeyError, TypeError):
        raise ControlUnreadable(
            r.id, "breaker_tripped payload needs integer count and window_h"
        ) from None


def _counted(results: list[NeedsHuman], last_resume: int) -> list[NeedsHuman]:
    """The results the breaker counts: after the last resume, and not a 0047 refusal."""
    return [n for n in results if n.row_id > last_resume and n.counts_toward_breaker]


def breaker(store: Store, cfg: Config, now: datetime) -> Flag | None:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if (rec := recorded_trip(store)) is not None:
        return rec
    rows, results = _load(store)
    last_resume = max((r.id for r in rows if r.kind == RESUME), default=0)
    floor = now - timedelta(hours=cfg.global_.breaker.per_h)
    hit = [n for n in _counted(results, last_resume) if _at(n.row_id, n.at) > floor]
    if len(hit) < cfg.global_.breaker.needs_human:
        return None
    reason = f"{len(hit)} needs-human results within {cfg.global_.breaker.per_h} h"
    return Flag(hit[0].at, "breaker", reason, hit[-1].row_id)


def record_breaker_trip(store: Store, cfg: Config, now: datetime) -> None:
    """Append `breaker_tripped` when tripped by the window and no trip is recorded yet."""
    if recorded_trip(store) is not None or breaker(store, cfg, now) is None:
        return
    _, results = _load(store)
    per_h = cfg.global_.breaker.per_h
    last_resume = max((r.id for r in store.ledger(kinds=(RESUME,))), default=0)
    floor = now - timedelta(hours=per_h)
    n = sum(1 for x in _counted(results, last_resume) if _at(x.row_id, x.at) > floor)
    store.ledger_append(TRIPPED, None, {"count": n, "window_h": per_h})
