# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`apt_security/<host>`: one alert per live-config host while security updates are pending
(decisions 0061, 0080 r5).

The reader is the host's newest COMPLETED apt plan (`latest_apt_plan`), never simply the
newest run: apt plans at most every 3 h, and a run in between carries only the cadence `wait`
row, which must not read as "nothing pending" (a false RECOVERED). A plan is found from its
evidence: `plan_into` writes the host's `apt_index_refresh` row only for a completed plan,
before the run's summary, so the plan's summary is the first `run_summary` after the newest
such row; its apt rows of the host are the plan (none: completed with nothing pending). A
refresh with no summary after it (the run is still going) is passed over, as is one whose next
summary carries a host-level apt row of the host (the cadence wait, a did_not_run, the busy row:
that is a later run, the plan's own summary was never written). A refresh at or below the
oldest kept summary id may have lost its summary to pruning: the walk stops there (unknown).
So summaries that only skipped apt are never read, and at most one summary per refresh is
decoded (launch review B6). No plan found: the key is returned as covered (held back, never
RECOVERED, 0021).

Pending: a package row whose why starts `security update; ` or `security update
(unconfirmed); ` (`label_rows`, ruling R9), with a new version (ruling R6: a removal never
raises it), that did not apply: every status except an `apply_now` / `apply_in_window` row
whose change passed (its why ends `; change <tag> passed`). A failed or not-started change
is still pending (ruling R11). A change set row (names space-joined) counts each member.

Title `<n> security updates pending on <host>` (fixed, no `autohotfix: ` prefix); the body
lists `name old → new`, cut at `BODY_MAX` by `build`. Priority `urgent` when a listed package
is a priority package (`apt.security.is_priority`, on the name without `:arch`), else `high`.
`since`: the earliest first-seen (`state.apt_seen`, watch mode) of the listed rows; when none
has one (install mode), the oldest completed plan of the unbroken run of plans with a pending
security update ending at the newest (skipped summaries neither extend nor break it). A row of
the wrong shape raises `ControlUnreadable` (`source_failed/apt_security`).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace

from autohotfix._commands import EXPLAIN
from autohotfix._text import safe
from autohotfix.apt.security import is_priority
from autohotfix.config.model import Config
from autohotfix.engine._run_apt import APT, REFRESH
from autohotfix.engine.run import SUMMARY
from autohotfix.notify import TITLE_MAX, Alert, build
from autohotfix.notify._run_sources import _rows
from autohotfix.state.apt_seen import recorded
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import LedgerRow, Store

PREFIX = "apt_security/"
SECURITY = ("security update; ", "security update (unconfirmed); ")
_APPLIED = re.compile(r"; change \S+ passed$")
_Plan = tuple[LedgerRow, list[dict]]


def _host_apt(r: LedgerRow, host_id: str) -> list[dict]:
    """The host's apt rows of one summary; a row of the host of the wrong shape raises."""
    out = []
    for x in _rows(r):
        if x["host"] != host_id:
            continue
        if not all(isinstance(x.get(k), str) for k in ("tree", "name", "why")) or any(
            x.get(k) is not None and not isinstance(x.get(k), str) for k in ("installed", "target")
        ):
            raise ControlUnreadable(r.id, "run_summary row of the wrong shape")
        if x["tree"] == APT:
            out.append(x)
    return out


def _plans(store: Store, host_id: str) -> Iterator[_Plan]:
    """The host's completed apt plans, newest first: (summary, its apt package rows). Each
    starts at an index refresh row of the host; its summary is the first one after it. Stops
    at a refresh older than every kept summary (its own may be pruned: unknown)."""
    floor = store.ledger_min_id(SUMMARY)
    last = None
    for r in reversed(store.ledger(host_id, kinds=(REFRESH,))):
        if floor is None or r.id <= floor:
            return
        s = store.ledger_after(SUMMARY, r.id)
        if s is None or s.id == last:  # a run still going; or the newer refresh's own summary
            continue
        rows = _host_apt(s, host_id)
        if any(not x["name"] for x in rows):  # a later run's skip row: this one's was not written
            continue
        last = s.id
        yield s, rows


def latest_apt_plan(store: Store, host_id: str) -> _Plan | None:
    """The newest completed apt plan of the host: (its run_summary row, the host's apt package
    rows, [] when nothing was pending), or None when no kept summary holds one."""
    return next(_plans(store, host_id), None)


def _pending(rows: list[dict]) -> list[dict]:
    return [
        x
        for x in rows
        if x["why"].startswith(SECURITY)
        and x["target"]
        and not (x["status"] in ("apply_now", "apply_in_window") and _APPLIED.search(x["why"]))
    ]


def _packages(x: dict) -> list[tuple[str, str, str]]:
    """(name, old, new) per member; a change set's fields are space-joined."""
    names, olds, news = x["name"].split(), (x["installed"] or "").split(), x["target"].split()
    if len(olds) == len(names) == len(news):
        return list(zip(names, olds, news, strict=True))
    if len(names) == 1:
        return [(x["name"], x["installed"] or "", x["target"])]
    return [(n, "", "") for n in names]  # versions that cannot be paired: names only


def _since(store: Store, host_id: str, pend: list[dict], plans: Iterator[_Plan], at: str) -> str:
    seen = recorded(store, host_id)
    got = [seen[(x["name"], x["target"])] for x in pend if (x["name"], x["target"]) in seen]
    if got:
        return min(got).isoformat(timespec="microseconds")
    for s, rows in plans:  # the unbroken streak of plans with a pending security update
        if not _pending(rows):
            break
        at = s.at
    return at


def apt_security(store: Store, cfg: Config) -> tuple[dict[str, Alert], frozenset[str]]:
    """(the open alerts, the keys of hosts with no completed plan: unknown, held back)."""
    out: dict[str, Alert] = {}
    unknown: set[str] = set()
    for host in sorted({h.id for h in cfg.hosts}):
        key = f"{PREFIX}{host}"
        plans = _plans(store, host)
        got = next(plans, None)
        if got is None:
            unknown.add(key)
            continue
        summary, rows = got
        pend = _pending(rows)
        if not pend:
            continue
        pkgs = [p for x in pend for p in _packages(x)]
        urgent = any(is_priority(n.split(":", 1)[0]) for n, _, _ in pkgs)
        listed = ", ".join(f"{n} {o} → {v}" if v else n for n, o, v in pkgs)
        since = _since(store, host, pend, plans, summary.at)
        close = (
            f"install them (or let unattended-upgrades); it clears when none is pending: "
            f"{EXPLAIN} --host {host}"
        )
        a = build(key, "security updates pending on", host, listed, since, close,
                  "urgent" if urgent else "high")  # fmt: skip
        title = safe(f"{len(pkgs)} security updates pending on {host}")[:TITLE_MAX]
        out[key] = replace(a, title=title)  # the fixed title has no "autohotfix: " prefix
    return out, frozenset(unknown)
