# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Runs pages (decision 0068 r4): the 50 newest run summaries, and one summary's rows and
changes. A did_not_run outcome is its own class and words, never "passed" (decision 0021)."""

from __future__ import annotations

from autohotfix.board import html
from autohotfix.board._guard import read
from autohotfix.board.html import esc
from autohotfix.board.page_home import check_rows, rows_table
from autohotfix.views import pages
from autohotfix.views.explain import SUMMARY

DNR = "did_not_run"


def outcome_cell(outcome: str) -> str:
    """The outcome as a table cell: a did_not_run says "did not run" under class outcome-dnr."""
    if outcome == DNR:
        return '<td class="outcome-dnr">did not run</td>'
    return f"<td>{esc(outcome)}</td>"


def render_list(ctx, store, cfg, params) -> tuple[int, str]:
    runs = read(lambda: pages.runs(store))
    if not runs:
        return 200, html.page("Runs", "<p>no run recorded yet</p>", params["csrf"])
    head = "".join(f"<th>{h}</th>" for h in ("run", "at", "outcome", "reason"))
    body = "".join(
        f'<tr><td><a href="/runs/{r["id"]:d}">{r["id"]:d}</a></td><td>{esc(r["at"])}</td>'
        f"{outcome_cell(r['outcome'])}<td>{esc(r['reason'])}</td></tr>"
        for r in runs
    )
    table = f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"
    return 200, html.page("Runs", table, params["csrf"])


def _load(store, ledger_id: int) -> dict | None:
    """The run, or None when no run_summary has that id. Only that absence is a 404: a
    KeyError from the read of a run that exists is a malformed row (cannot tell)."""
    if not any(r.id == ledger_id and r.kind == SUMMARY for r in store.ledger()):
        return None
    try:
        run = pages.run(store, ledger_id)
    except KeyError as e:
        raise ValueError("a run summary could not be read") from e
    check_rows(run["rows"])
    for ch in run["changes"]:
        if not isinstance(ch, dict):
            raise TypeError("a run's change is not a mapping")
    return run


def _changes(changes: list[dict]) -> str:
    if not changes:
        return "<p>none</p>"
    cells = [[c.get("host") or "", c.get("tag"), c.get("outcome"), c.get("all_checks_ran")]
             for c in changes]  # fmt: skip
    return html.table(["host", "change", "outcome", "all checks ran"], cells)


def render_one(ctx, store, cfg, params) -> tuple[int, str]:
    run = read(lambda: _load(store, int(params["n"])))
    if run is None:
        return 404, html.page("Not found", "<p>No such run.</p>", params["csrf"])
    head = "".join(f"<th>{h}</th>" for h in ("run", "at", "outcome", "reason"))
    meta = (
        f"<table><thead><tr>{head}</tr></thead><tbody><tr><td>{run['id']:d}</td>"
        f"<td>{esc(run['at'])}</td>{outcome_cell(run['outcome'])}<td>{esc(run['reason'])}</td>"
        "</tr></tbody></table>"
    )
    body = meta + "<h2>Rows</h2>" + rows_table(run["rows"])
    body += "<h2>Changes</h2>" + _changes(run["changes"])
    return 200, html.page(f"Run {run['id']:d}", body, params["csrf"])
