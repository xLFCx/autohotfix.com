# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Activity page (decision 0081 r1): what each job is doing now and the merged log.

No script (the CSP is unchanged): the source chips, the line counts and follow are plain links,
and follow is a 10 second meta refresh. Every log line and detail is free text (`html.free`, the
full redaction of 0068 r7); a link goes only to `/runs/<n>` or `/hosts/<id>`. A source that
cannot be read is named above the log, and the others still show (0021).
"""

from __future__ import annotations

import re
from urllib.parse import urlencode

from autohotfix._ids import HOST_ID_RE
from autohotfix.board import html
from autohotfix.board.html import esc
from autohotfix.board.page_runs import outcome_cell
from autohotfix.views import activity
from autohotfix.views.activity import JobNow, Line

_RUN_LINK = re.compile(r"\A/runs/[0-9]{1,12}\Z")
_STATE_CLASS = {"ended without a result": "did-not-run", "cannot tell": "cannot-tell"}
NOT_APPLIANCE = (
    "This install is not the appliance image: it runs no appliance jobs, so the log shows "
    "recorded events only."
)


def href(lines: int, src: set[str], follow: bool) -> str:
    """The page's own URL for a choice (every source on is no `src` at all)."""
    q: list[tuple[str, str]] = [("lines", str(lines))]
    if src != set(activity.SOURCES):
        q += [("src", s) for s in activity.SOURCES if s in src]
    if follow:
        q.append(("follow", "1"))
    return "/activity?" + urlencode(q)


def _link(url: str, text: str, extra: str = "") -> str:
    return f'<a{extra} href="{html.attr(url)}">{esc(text)}</a>'


def _now_table(rows: list[JobNow]) -> str:
    head = "".join(f"<th>{h}</th>" for h in ("job", "now", "since", "last result", "at",
                                              "next run", "detail"))  # fmt: skip
    body = ""
    for r in rows:
        cls = _STATE_CLASS.get(r.state)
        state = f'<td class="{cls}">' if cls else "<td>"
        body += (
            f"<tr><td>{esc(r.job)}</td>{state}{esc(r.state)}</td><td>{html.free(r.since)}</td>"
            f"{outcome_cell(r.last_outcome)}<td>{html.free(r.last_at)}</td><td>{esc(r.next_due)}</td>"
            f"<td>{html.free(r.detail)}</td></tr>"
        )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _chips(lines: int, src: set[str], follow: bool) -> str:
    out = []
    for s in activity.SOURCES:
        on = s in src
        flip = (src - {s}) if on else (src | {s})
        cls = "chip on" if on else "chip off"
        out.append(f'<a class="{cls}" href="{html.attr(href(lines, flip or set(activity.SOURCES), follow))}"'
                   f">{esc(s)}</a>")  # fmt: skip
    return '<p class="chips">Sources: ' + " ".join(out) + "</p>"


def _counts(lines: int, src: set[str], follow: bool) -> str:
    out = []
    for n in activity.LINES:
        cur = ' aria-current="true"' if n == lines else ""
        out.append(f'<a href="{html.attr(href(n, src, follow))}"{cur}>{n:d}</a>')
    return '<p class="counts">Lines: ' + " ".join(out) + "</p>"


def _follow(lines: int, src: set[str], follow: bool) -> str:
    if follow:
        return (f"<p>Refreshing every {activity.FOLLOW_S:d} s. "
                f"{_link(href(lines, src, False), 'Stop')}</p>")  # fmt: skip
    return f"<p>{_link(href(lines, src, True), f'Refresh every {activity.FOLLOW_S:d} s')}</p>"


def _safe_link(link: str | None) -> str | None:
    if link is None:
        return None
    if _RUN_LINK.fullmatch(link):
        return link
    if link.startswith("/hosts/") and HOST_ID_RE.fullmatch(link[len("/hosts/") :]):
        return link
    return None


def _item(line: Line) -> str:
    text = html.free(line.text)
    if (url := _safe_link(line.link)) is not None:
        text = f'<a href="{html.attr(url)}">{text}</a>'
    return (f'<li><time>{html.free(line.at)}</time> <span class="src">{esc(line.source)}</span> '
            f'<span class="text">{text}</span></li>')  # fmt: skip


def render(ctx, store, cfg, params) -> tuple[int, str]:
    lines = params.get("lines", activity.DEFAULT_LINES)
    src = set(params.get("src") or activity.SOURCES)
    follow = params.get("follow", False) is True
    L = activity.layout_of(ctx.appliance_status)
    jobs = activity.now(L, ctx.clock())
    got, problems = activity.log(store, L, src, lines)
    now = _now_table(jobs) if L is not None else f"<p>{esc(NOT_APPLIANCE)}</p>"
    trouble = "".join(f'<p class="cannot-tell">{esc(p)}</p>' for p in problems)
    if got:
        log = '<ol class="log">' + "".join(_item(ln) for ln in got) + "</ol>"
    else:
        log = '<ol class="log"></ol><p>no lines in the chosen sources yet</p>'
    body = (
        '<p class="lede">What each autohotfix job is doing now, and what the jobs and the '
        'recorded events said, newest first. Each run is at <a href="/runs">Runs</a>.</p>'
        + "<h2>Now</h2>"
        + now
        + "<h2>Log</h2>"
        + _chips(lines, src, follow)
        + _counts(lines, src, follow)
        + _follow(lines, src, follow)
        + trouble
        + log
    )
    refresh = activity.FOLLOW_S if follow else None
    return 200, html.page("Activity", body, params["csrf"], params.get("message"), refresh=refresh)
