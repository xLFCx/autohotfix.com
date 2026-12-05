# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Workers page `/workers` (decision 0079 r7) and each host's Workers table (r7, on
`/hosts/<id>`). A banner counts every worker of the configured hosts by state; a GET form
filters by `q` (host id or unit name, case-insensitive substring) and `problems=1` (failed,
warning, not sampled), combined with AND; one collapsible group per host holds its tiles, worst
first, with the System group of r3 nested inside. A host that was not sampled shows its reason
and its kept units as "Not sampled", never their kept states (r4). Read-only (r8): the one form
is the GET filter, there is no action, no address, no inline style and no script. The
host-status read runs inside `read`, so an unreadable store is a 503 "cannot tell" (0068 r6)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from urllib.parse import parse_qs

from autohotfix.board import html
from autohotfix.board._guard import read
from autohotfix.board.html import esc
from autohotfix.state import hoststat
from autohotfix.state.hoststat import HostSnap, UnitSnap
from autohotfix.views import workers
from autohotfix.views.workers import SEVERITY, WorkerState

DASH = "–"
Q_MAX = 100  # a longer `q` is ignored
_PROBLEMS = frozenset({"failed", "warning", "not_sampled"})
_WORD: dict[WorkerState, str] = {"ok": "OK", "warning": "Warning", "failed": "Failed",
                                  "idle": "Idle", "not_sampled": "Not sampled"}  # fmt: skip
_BANNER: tuple[WorkerState, ...] = ("ok", "warning", "failed", "idle", "not_sampled")


def _text_of(state: WorkerState) -> str:
    return state.replace("_", " ")


def _query(raw: str) -> tuple[str, bool]:
    """(q, problems) from the raw query string; unknown params are ignored, a q longer than
    Q_MAX or a query that cannot be parsed is no filter."""
    try:
        got = parse_qs(raw, max_num_fields=20)
    except ValueError:
        return "", False
    q = (got.get("q") or [""])[0].strip()
    return ("" if len(q) > Q_MAX else q), "1" in got.get("problems", [])


def configured_latest(store, ids: set[str]):
    """Host status of the configured hosts only (R15), for both pages. Callers run it inside
    `read`, so a store that cannot be read is "cannot tell" (0068 r6), never hosts that only
    look not sampled."""
    snaps, units = hoststat.latest(store)
    return ({k: v for k, v in snaps.items() if k in ids},
            {k: v for k, v in units.items() if k in ids})  # fmt: skip


def judged(
    snap: HostSnap | None, units: Sequence[UnitSnap], now: datetime
) -> tuple[bool, str, list[tuple[UnitSnap, WorkerState]]]:
    """(sampled, why, units with their state, worst first then by name); a host that was not
    sampled gives every unit "not_sampled" (decision 0079 r4)."""
    sampled, why = workers.host_sampled(snap, now)
    out = [(u, workers.judge(u, now) if sampled else "not_sampled") for u in units]
    out.sort(key=lambda p: (SEVERITY.index(p[1]), p[0].name))
    return sampled, why, out


def shown_name(u: UnitSnap) -> str:
    """The unit name, with "×N" for a collapsed template of more than one instance (decision
    0079 r2)."""
    return f"{u.name} ×{u.count}" if "@" in u.name and u.count > 1 else u.name


def _notes(snap: HostSnap | None) -> list[str]:
    """What the last sample could not tell about the unit list (0079 r1, r5)."""
    if snap is None:
        return []
    out = []
    if hoststat.UNITS_UNKNOWN & set(snap.missing):
        out.append("units: unknown in the last sample")
    if snap.truncated:
        out.append("units: truncated")
    return out


def read_command(u: UnitSnap, state: WorkerState) -> str:
    """The command that reads this unit on the host (decision 0079 r2, r7)."""
    if "@" in u.name:
        pattern = f"'{u.name.split('@', 1)[0]}@*'"
        return f"systemctl --failed {pattern}" if state == "failed" else (
            f"systemctl list-units {pattern}")  # fmt: skip
    if u.kind == "timer":
        return f"systemctl list-timers {u.name}"
    return f"journalctl -u {u.name}"


# --- the host page's Workers table -----------------------------------------------------------

_TABLE_HEAD = ("unit", "state", "active", "since", "restarts 24 h", "memory", "last result",
               "last run", "next run", "read with")  # fmt: skip


def _when(t: datetime | None) -> str:
    return DASH if t is None else t.isoformat(timespec="seconds")


def _table_row(u: UnitSnap, state: WorkerState) -> str:
    if state == "not_sampled":
        cells = [esc(shown_name(u)), esc(_WORD[state]), *([DASH] * 7)]
    else:
        cells = [
            esc(shown_name(u)),
            esc(_WORD[state]),
            esc(f"{u.active}/{u.sub}"),
            DASH if u.since_s is None else esc(workers.compact(u.since_s)),
            str(u.restarts_24h) if u.restarts_24h else DASH,
            DASH if u.memory is None else esc(workers.size(u.memory)),
            esc(u.result) if u.result else DASH,
            esc(_when(u.last)),
            esc(_when(u.next)),
        ]
    cells.append(f"<code>{esc(read_command(u, state))}</code>")
    tds = "".join(f"<td>{c}</td>" for c in cells)
    return f'<tr class="st-{state}">{tds}</tr>'


def host_section(snap: HostSnap | None, units: Sequence[UnitSnap], now: datetime) -> str:
    """`<h2 id="workers">` and the host's units with the command to read each (r7)."""
    sampled, why, got = judged(snap, units, now)
    out = '<h2 id="workers">Workers</h2>'
    if not sampled:
        out += f'<p class="why">{html.free(workers.not_sampled_text(why))}</p>'
    for note in _notes(snap):
        if note == "units: truncated":
            note += "; units beyond the cap are not judged or shown"
        elif snap is not None and snap.ok:
            note += "; these units are from an older sample"
        out += f'<p class="why">{esc(note)}.</p>'
    if not got:
        return out + "<p>No workers stored.</p>"
    head = "".join(f"<th>{esc(h)}</th>" for h in _TABLE_HEAD)
    body = "".join(_table_row(u, s) for u, s in got)
    return out + (
        f'<div class="table-wrap"><table class="workers"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


# --- the Workers page ------------------------------------------------------------------------


def _tile(host_id: str, u: UnitSnap, state: WorkerState, now: datetime) -> str:
    parts = [f'<span class="tname">{esc(shown_name(u))}</span>',
             f'<span class="tstate">{esc(_WORD[state])}</span>']  # fmt: skip
    if state != "not_sampled":  # never the kept state of a host that was not sampled (r4)
        parts.append(f'<span class="tdetail">{esc(workers.detail(u, now))}</span>')
        if u.restarts_24h > 0:
            restarts = workers.plural(u.restarts_24h, "restart") + " in 24 h"
            parts.append(f'<span class="trestarts">{esc(restarts)}</span>')
    href = f"/hosts/{html.attr(host_id)}#workers"
    return f'<a class="tile st-{state}" href="{href}">{"".join(parts)}</a>'


def _counts(states: Sequence[WorkerState]) -> str:
    got = [f"{states.count(s)} {_text_of(s)}" for s in SEVERITY if states.count(s)]
    return ", ".join(got) or "none"


def _group(host_id: str, sampled: bool, why: str, snap: HostSnap | None,
           got: list[tuple[UnitSnap, WorkerState]], now: datetime) -> str:  # fmt: skip
    states = [s for _, s in got]
    open_ = not sampled or any(s in _PROBLEMS for s in states)
    worst = workers.worst(states) or ("not_sampled" if not sampled else "ok")
    head = f"{host_id} · {workers.plural(len(got), 'worker')}: {_counts(states)}"
    out = [f"<summary>{esc(head)}</summary>"]
    if not sampled:
        out.append(f'<p class="why">{html.free(workers.not_sampled_text(why))}</p>')
    out += [f'<p class="why">{esc(note)}</p>' for note in _notes(snap)]
    main = [_tile(host_id, u, s, now) for u, s in got if not workers.is_system(u.name)]
    system = [(u, s) for u, s in got if workers.is_system(u.name)]
    if main:
        out.append(f'<div class="tiles">{"".join(main)}</div>')
    if system:
        sys_open = " open" if any(s in ("failed", "warning") for _, s in system) else ""
        tiles = "".join(_tile(host_id, u, s, now) for u, s in system)
        out.append(
            f'<details class="system"{sys_open}><summary>System ({len(system)})</summary>'
            f'<div class="tiles">{tiles}</div></details>'
        )
    return f'<details class="wgroup st-{worst}"{" open" if open_ else ""}>{"".join(out)}</details>'


def _keep(host_id: str, u: UnitSnap, state: WorkerState, q: str, problems: bool) -> bool:
    if q and q not in host_id.lower() and q not in u.name.lower():
        return False
    return not problems or state in _PROBLEMS


def _form(q: str, problems: bool) -> str:
    checked = " checked" if problems else ""
    return (
        '<form class="wfilter" method="get" action="/workers" role="search">'
        f'<label>Search <input type="search" name="q" value="{html.attr(q)}" '
        f'maxlength="{Q_MAX}" autocomplete="off"></label> '
        f'<label><input type="checkbox" name="problems" value="1"{checked}> problems only</label> '
        '<button type="submit">Filter</button></form>'
    )


def page_body(host_ids: list[str], latest, now: datetime, q: str, problems: bool) -> str:
    snaps, units = latest
    counted: list[WorkerState] = []
    groups = []
    needle = q.lower()
    for hid in sorted(host_ids):  # by id, like /hosts
        snap = snaps.get(hid)
        sampled, why, got = judged(snap, units.get(hid, []), now)
        # A host not sampled with no stored units counts once, so it is never silent.
        counted += [s for _, s in got] or ([] if sampled else ["not_sampled"])
        kept = [(u, s) for u, s in got if _keep(hid, u, s, needle, problems)]
        if kept:
            groups.append(_group(hid, sampled, why, snap, kept, now))
        elif not got and (not needle or needle in hid.lower()) and not (problems and sampled):
            groups.append(_group(hid, sampled, why, snap, [], now))
    banner = ", ".join(f"{counted.count(s)} {_text_of(s)}" for s in _BANNER)
    times = [s.at for s in snaps.values() if s.ok]  # a failed try is not a collection
    if times:
        banner += f" · collected {max(times).isoformat(timespec='seconds')}"
    worst = workers.worst(counted) or "none"
    out = f'<p class="wbanner st-{worst}" role="status">{esc(banner)}</p>' + _form(q, problems)
    if groups:
        return out + f'<section class="wgroups">{"".join(groups)}</section>'
    empty = "Nothing matches this filter." if (q or problems) else "No workers yet."
    return out + f'<section class="wgroups"><p class="empty">{esc(empty)}</p></section>'


def render(ctx, store, cfg, params) -> tuple[int, str]:
    now = ctx.clock()
    q, problems = _query(params.get("query", ""))
    ids = [h.id for h in cfg.hosts]
    latest = read(lambda: configured_latest(store, set(ids)))
    body = page_body(ids, latest, now, q, problems)
    return 200, html.page("Workers", body, params["csrf"], params.get("message"))
