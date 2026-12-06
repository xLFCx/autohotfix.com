# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The host page's apt section and the Hosts overview's apt badge (decision 0080 r6, ruling R28).

The board reads apt state only from the host's newest `apt_outcome` row (`notify._apt_source`,
the same reader and the same 7-day stale rule): `mode {watch, why, last_run, next_run}`, `counts
{security, regular}` and `unfixed {binary: n}`. It computes nothing from run summaries. No
outcome is `apt not checked yet`; an outcome older than 7 days adds ` (last checked <date>)`.
A row of the wrong shape raises `ControlUnreadable` (the page says it cannot tell, 0021).
Every value goes through `html.esc` / `html.free`; no inline style or script.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from autohotfix.board import html
from autohotfix.board.page_workers import _when
from autohotfix.engine._run_apt import CONFIG_OFF
from autohotfix.notify._apt_source import STALE, _newest
from autohotfix.notify._run_sources import row_at
from autohotfix.state.controls import ControlUnreadable
from autohotfix.state.store import LedgerRow, Store

NOT_CHECKED = "apt not checked yet"


@dataclass(frozen=True)
class AptView:
    at: datetime
    watch: bool | None  # None: the outcome carries no mode (an older row)
    why: str
    next_run: datetime | None
    security: int | None
    regular: int | None
    unfixed: int


def _bad(r: LedgerRow, what: str) -> ControlUnreadable:
    return ControlUnreadable(r.id, f"apt_outcome {what} of the wrong shape")


def _iso(r: LedgerRow, v: object) -> datetime | None:
    if v is None:
        return None
    if not isinstance(v, str):
        raise _bad(r, "mode")
    try:
        d = datetime.fromisoformat(v)
    except ValueError:
        raise _bad(r, "mode") from None
    return d


def _count(r: LedgerRow, c: dict, k: str) -> int:
    v = c.get(k)
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise _bad(r, "counts")
    return v


def view(store: Store, host_id: str) -> AptView | None:
    """The host's newest outcome as the board shows it, or None when there is none."""
    r = _newest(store, host_id)
    if r is None:
        return None
    p = r.payload
    if not isinstance(p, dict):
        raise _bad(r, "row")
    watch, why, nxt = None, "", None
    if "mode" in p:
        m = p["mode"]
        if not isinstance(m, dict) or not isinstance(m.get("watch"), bool):
            raise _bad(r, "mode")
        if not isinstance(m.get("why"), str):
            raise _bad(r, "mode")
        watch, why, nxt = m["watch"], m["why"], _iso(r, m.get("next_run"))
    sec = reg = None
    if "counts" in p:
        c = p["counts"]
        if not isinstance(c, dict):
            raise _bad(r, "counts")
        sec, reg = _count(r, c, "security"), _count(r, c, "regular")
    unfixed = p.get("unfixed", {})
    if not isinstance(unfixed, dict) or any(
        isinstance(n, bool) or not isinstance(n, int) for n in unfixed.values()
    ):
        raise _bad(r, "unfixed")
    return AptView(row_at(r), watch, why, nxt, sec, reg, sum(unfixed.values()))


UNREADABLE = object()  # the overview's marker for a host whose outcome cannot be read


def view_or_unreadable(store: Store, host_id: str):
    """`view`, but a row of the wrong shape is `UNREADABLE` (the overview shows `?` for that
    host only); the host's own page calls `view` and keeps its 503."""
    try:
        return view(store, host_id)
    except ControlUnreadable:
        return UNREADABLE


def mode_line(v: AptView, stale: bool = False) -> str | None:
    """The mode line, exactly as the spec words it; None when the outcome has no mode. A stale
    outcome names no next run (it would be a past time)."""
    if v.watch is None:
        return None
    if v.watch and v.why == CONFIG_OFF:
        return CONFIG_OFF
    if not v.watch:
        return "unattended-upgrades: off; autohotfix installs apt updates"
    if v.next_run is None or stale:
        return "unattended-upgrades: on"
    return f"unattended-upgrades: on (next run {_when(v.next_run)})"


def counts_line(v: AptView) -> str | None:
    if v.security is None or v.regular is None:
        return None
    return f"security {v.security} · regular {v.regular} · unfixed advisories {v.unfixed}"


def section(v: AptView | None, now: datetime) -> str:
    """The host page's apt section."""
    if v is None:
        return f'<h2>apt</h2><p class="apt">{html.esc(NOT_CHECKED)}</p>'
    stale = now - v.at > STALE
    lines = [mode_line(v, stale), counts_line(v)]
    body = "".join(f"<p>{html.esc(x)}</p>" for x in lines if x)
    if v.watch is not None and v.why and v.why != CONFIG_OFF:
        body += f'<p class="why">{html.free(v.why)}</p>'
    if stale:
        body += f"<p>{html.esc(f'(last checked {v.at.date().isoformat()})')}</p>"
    return f'<h2>apt</h2><div class="apt">{body}</div>'


def badge_text(v: AptView | None) -> str | None:
    """`u-u` (unattended-upgrades installs), `apt auto` (autohotfix installs) or `apt off`
    (config); none without an outcome or a mode."""
    if v is None or v.watch is None:
        return None
    if not v.watch:
        return "apt auto"
    return "apt off" if v.why == CONFIG_OFF else "u-u"
