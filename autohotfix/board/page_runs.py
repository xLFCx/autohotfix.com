# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Runs pages (decision 0068 r4): the 50 newest run summaries, and one summary's rows and
changes. A did_not_run outcome is its own class and words, never "passed" (decision 0021)."""

from __future__ import annotations

from autohotfix.board import html
from autohotfix.board._guard import read
from autohotfix.board._shape import DNR, check_outcome, check_rows
from autohotfix.board.html import esc
from autohotfix.board.page_home import rows_table
from autohotfix.views import pages
from autohotfix.views.explain import SUMMARY


def outcome_cell(outcome: str) -> str:
    """The outcome as a table cell: a did_not_run says "did not run" under class outcome-dnr."""
    if outcome == DNR:
        return '<td class="outcome-dnr">did not run</td>'
    return f"<td>{esc(outcome)}</td>"


def _runs(store) -> list[dict]:
    runs = pages.runs(store)
    for r in runs:
        check_outcome(r["outcome"])
    return runs


def render_list(ctx, store, cfg, params) -> tuple[int, str]:
    runs = read(lambda: _runs(store))
    if not runs:
        return 200, html.page(
            "Runs", "<p>no run recorded yet</p>", params["csrf"], params.get("message")
        )
    head = "".join(f"<th>{h}</th>" for h in ("run", "at", "outcome", "reason"))
    body = "".join(
        f'<tr><td><a href="/runs/{r["id"]:d}">{r["id"]:d}</a></td><td>{esc(r["at"])}</td>'
        f"{outcome_cell(r['outcome'])}<td>{html.free(r['reason'])}</td></tr>"
        for r in runs
    )
    table = f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"
    return 200, html.page("Runs", table, params["csrf"], params.get("message"))


def _load(store, ledger_id: int) -> dict | None:
    """The run, or None when no run_summary has that id. Only that absence is a 404: a
    KeyError from the read of a run that exists is a malformed row (cannot tell)."""
    found = store.ledger_row(ledger_id)  # a pruned summary is gone: 404 (launch review B6)
    if found is None or found.kind != SUMMARY:
        return None
    try:  # from the row just read: a prune after this read cannot make it a 503 (p27 G5 F)
        run = pages.run_from_row(found)
    except KeyError as e:
        raise ValueError("a run summary could not be read") from e
    check_outcome(run["outcome"])
    check_rows(run["rows"])
    for ch in run["changes"]:
        if not isinstance(ch, dict):
            raise TypeError("a run's change is not a mapping")
        for k in ("host", "tag", "outcome"):
            if not isinstance(ch.get(k), str) or not ch[k]:
                raise TypeError(f"a run's change has no {k}")
        check_outcome(ch["outcome"])
        if not isinstance(ch.get("all_checks_ran"), bool):
            raise TypeError("a run's change has no all_checks_ran")
    return run


def _changes(changes: list[dict]) -> str:
    if not changes:
        return "<p>none</p>"
    head = "".join(f"<th>{h}</th>" for h in ("host", "change", "outcome", "all checks ran"))
    body = "".join(
        f"<tr><td>{esc(c['host'])}</td><td>{esc(c['tag'])}</td>{outcome_cell(c['outcome'])}"
        f"<td>{esc(c['all_checks_ran'])}</td></tr>"
        for c in changes
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render_one(ctx, store, cfg, params) -> tuple[int, str]:
    run = read(lambda: _load(store, int(params["n"])))
    if run is None:
        return 404, html.page(
            "Not found", "<p>No such run.</p>", params["csrf"], params.get("message")
        )
    head = "".join(f"<th>{h}</th>" for h in ("run", "at", "outcome", "reason"))
    meta = (
        f"<table><thead><tr>{head}</tr></thead><tbody><tr><td>{run['id']:d}</td>"
        f"<td>{esc(run['at'])}</td>{outcome_cell(run['outcome'])}"
        f"<td>{html.free(run['reason'])}</td>"
        "</tr></tbody></table>"
    )
    body = meta + "<h2>Rows</h2>" + rows_table(run["rows"])
    body += "<h2>Changes</h2>" + _changes(run["changes"])
    return 200, html.page(f"Run {run['id']:d}", body, params["csrf"], params.get("message"))
