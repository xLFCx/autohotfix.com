# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The alert sources that read `run_summary` rows: `did_not_run/*` and `no_run` (decision 0061).

- `did_not_run/<host>`: in both of the two newest summaries the host has a row with status
  `did_not_run` or `lock_busy` (any such row of the host counts; `kill_switch` and `breaker`
  rows have their own sources). `since` is the first summary of that unbroken streak (the
  oldest kept summary when the streak is longer than the RUN_SUMMARY_KEEP the ledger keeps).
  Rows whose why starts `vulnerability lookup failed` do not count (`vulnerability_lookup`).
- `did_not_run/run`: the two newest summaries both have outcome `did_not_run`, no rows, and
  a null or absent `kill_switch` and `breaker` (a run that selected no host while one of
  those stopped it is that control's own alert, not a duplicate here).
- `no_run`: the newest summary is more than `NO_RUN_AFTER` old; with no summary, the age is
  taken from the state DB's birth row (`state_init`, or an older DB's `config_bootstrap`, the
  two kinds `state.check` accepts). Neither row: cannot tell, so it raises (0021).

A summary or row of the wrong shape raises `ControlUnreadable` with the ledger row id, which
`open_alerts` turns into `source_failed/<source>`; it is never read as "nothing to say".
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from itertools import chain

from autohotfix._commands import EXPLAIN
from autohotfix.engine._run_cve import OSV_WHY
from autohotfix.engine.run import SUMMARY
from autohotfix.notify import Alert, build
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.init import KIND as STATE_INIT
from autohotfix.state.store import LedgerRow, Store

NO_RUN_AFTER = timedelta(hours=3)
BAD = frozenset({"did_not_run", "lock_busy"})
_BIRTH = ("config_bootstrap", STATE_INIT)  # the kinds `state.check` accepts as ours
_EXPLAIN = EXPLAIN


def row_at(row: LedgerRow) -> datetime:
    try:
        d = datetime.fromisoformat(row.at)
    except (TypeError, ValueError):
        raise ControlUnreadable(row.id, "unparseable at") from None
    return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)


def _rows(r: LedgerRow) -> list[dict]:
    p = r.payload
    rows = p.get("rows") if isinstance(p, dict) else None
    if not isinstance(rows, list) or not isinstance(p.get("outcome"), str):
        raise ControlUnreadable(r.id, "run_summary without outcome or rows")
    for x in rows:
        if not isinstance(x, dict) or any(
            not isinstance(x.get(k), str) for k in ("host", "status")
        ):
            raise ControlUnreadable(r.id, "run_summary row without host or status")
    return rows


def _bad_rows(r: LedgerRow, host: str | None = None) -> list[dict]:
    """The did_not_run / lock_busy rows of this summary that count for a host: a row whose why
    starts `vulnerability lookup failed` is the `vulnerability_lookup` alert's (decision 0061
    plan 12 amendment, 0064 r5), never a host's."""
    return [
        x
        for x in _rows(r)
        if x["status"] in BAD
        and (host is None or x["host"] == host)
        and not str(x.get("why", "")).startswith(OSV_WHY)
    ]


def _bad_why(r: LedgerRow, host: str) -> str | None:
    """The why of the host's first counted did_not_run / lock_busy row, else None."""
    for x in _bad_rows(r, host)[:1]:
        why = x.get("why")
        return f"{x['status']}: {why}" if isinstance(why, str) else x["status"]
    return None


def _empty_dnr(r: LedgerRow) -> bool:
    """did_not_run with no rows, and not stopped by the kill switch or breaker (own sources)."""
    p = r.payload
    stopped = p.get("kill_switch") is not None or p.get("breaker") is not None
    return p.get("outcome") == "did_not_run" and not _rows(r) and not stopped


FIRST, PAGE = 2, 32  # summaries read per page of a newest-first walk (launch review B6)


def _newest_first(store: Store) -> Iterator[LedgerRow]:
    """Every kept summary, newest first, read a page at a time: a walk that stops early never
    decodes the rest (launch review B6)."""
    size = FIRST
    page = store.ledger_newest(SUMMARY, size)
    while page:
        yield from page
        if len(page) < size:
            return
        size = PAGE
        page = store.ledger_newest(SUMMARY, size, before=page[-1].id)


def _streak_starts(summaries: Iterator[LedgerRow], hits: dict) -> dict[str, LedgerRow]:
    """Per key, the oldest summary of the unbroken run of its `hit` summaries ending at the
    newest (`summaries` newest first). One walk for every key; it stops once every run broke."""
    start: dict[str, LedgerRow] = {}
    alive = dict(hits)
    for r in summaries:
        if not alive:
            break
        for k, hit in list(alive.items()):
            if hit(r):
                start[k] = r
            else:
                del alive[k]
    return start


def did_not_run(store: Store) -> dict[str, Alert]:
    walk = _newest_first(store)
    newest, older = next(walk, None), next(walk, None)
    if newest is None or older is None:
        return {}
    out: dict[str, Alert] = {}
    hosts = sorted({x["host"] for x in _bad_rows(newest)})
    hosts = [h for h in hosts if _bad_why(older, h) is not None]
    run = _empty_dnr(older) and _empty_dnr(newest)
    hits = {f"h/{h}": (lambda r, h=h: _bad_why(r, h) is not None) for h in hosts}
    if run:
        hits["run"] = _empty_dnr
    first = _streak_starts(chain((newest, older), walk), hits)
    for host in hosts:
        close = f"check the host: {_EXPLAIN} --host {host}"
        why = _bad_why(newest, host) or ""
        since = first.get(f"h/{host}", newest).at
        out[f"did_not_run/{host}"] = build(
            f"did_not_run/{host}", "did not run on", host, why, since, close, "default"
        )
    if run:
        reason = newest.payload.get("reason")
        reason = reason if isinstance(reason, str) else "no reason recorded"
        close = f"check the config, state and controls: {_EXPLAIN}"
        since = first.get("run", newest).at
        out["did_not_run/run"] = build(
            "did_not_run/run", "run did not run", "", reason, since, close, "default"
        )
    return out


def no_run(store: Store, now: datetime) -> dict[str, Alert]:
    summaries = store.ledger_newest(SUMMARY, 1)  # never decode every summary (B6)
    if summaries:
        last = summaries[0]
        what = f"the newest run summary is from {last.at}"
    else:
        birth = store.ledger(kinds=_BIRTH)
        if not birth:
            raise LookupError("no run_summary and no state_init row")
        last = birth[0]
        what = f"no run recorded since the state DB was created at {last.at}"
    if now - row_at(last) <= NO_RUN_AFTER:
        return {}
    hours = int(NO_RUN_AFTER.total_seconds() // 3600)
    reason = f"{what}, more than {hours} h ago"
    close = f"check that `autohotfix run` is scheduled and runs: {_EXPLAIN}"
    return {
        "no_run": build("no_run", f"no run for {hours} h", "", reason, last.at, close, "default")
    }
