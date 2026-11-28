# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The Hosts pages (decision 0068 r3): one row per host (id, never the address) and one
host's rows."""

from __future__ import annotations

from autohotfix import _commands
from autohotfix.board import html
from autohotfix.board._guard import read
from autohotfix.board._shape import check_rows
from autohotfix.board.html import esc
from autohotfix.board.page_home import rows_table
from autohotfix.views import pages


def _wins(spans: list[list[str]]) -> str:
    return ", ".join(f"{a}-{b}" for a, b in spans) or "none"


def _state(h: dict) -> str:
    return "approved" if h["approved"] else ("watch" if h["watch"] else "not approved")


def _row(h: dict) -> list[object]:
    w = h["windows"]
    hold = h["hold"]
    held = "" if hold is None else f"{hold['reason']} (since {hold['since']})"
    counts = ", ".join(f"{k} {v}" for k, v in sorted(h["counts"].items())) or "none"
    return [h["id"], _state(h), h["paused_until"] or "", held,
            f"deploy {_wins(w['deploy'])}; reboot {_wins(w['reboot'])}; {w['tz']}",
            counts, "; ".join(h["did_not_run"])]  # fmt: skip


def render_list(ctx, store, cfg, params) -> tuple[int, str]:
    got = read(lambda: pages.hosts(cfg, store, ctx.clock()))
    head = ["host", "state", "paused until", "hold", "windows", "newest run rows", "did not run"]
    cells = [_row(h) for h in got]
    links = "".join(f'<li><a href="/hosts/{esc(h["id"])}">{esc(h["id"])}</a></li>' for h in got)
    body = html.table(head, cells) + f"<ul>{links}</ul>"
    return 200, html.page("Hosts", body, params["csrf"], params.get("message"))


def _checked(cfg, store, now, host) -> list[dict]:
    rows = pages.host_rows(cfg, store, now, host)
    check_rows(rows)
    return rows


def render_one(ctx, store, cfg, params) -> tuple[int, str]:
    host = params["id"]
    try:
        rows = read(lambda: _checked(cfg, store, ctx.clock(), host))
    except KeyError:
        return 404, html.page(
            "Not found", "<p>No such host.</p>", params["csrf"], params.get("message")
        )
    body = f"<h2>Rows of the newest run</h2>{rows_table(rows)}"
    hold = next(h for h in read(lambda: pages.hosts(cfg, store, ctx.clock())) if h["id"] == host)
    if hold["hold"] is not None:
        body += f"<p>hold: <code>{esc(_commands.hold_release(host))}</code></p>"
    return 200, html.page(f"Host {host}", body, params["csrf"], params.get("message"))
