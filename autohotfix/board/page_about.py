# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""The About page (decision 0068 r5): version, source link, and the outbound destinations in
use. A notify channel appears by host name only, never its path, topic, user or secret."""

from __future__ import annotations

from autohotfix.board import html
from autohotfix.board._guard import read
from autohotfix.board.html import esc
from autohotfix.views import pages


def _load(cfg) -> dict:
    data = pages.about(cfg)
    if not all(isinstance(d, str) and d for d in data["destinations"]):
        raise TypeError("a destination is not a string")
    return data


def render(ctx, store, cfg, params) -> tuple[int, str]:
    data = read(lambda: _load(cfg))
    items = "".join(f"<li>{esc(d)}</li>" for d in data["destinations"])
    body = (
        f"<p>autohotfix {esc(data['version'])}</p>"
        f'<p>Source: <a href="{esc(data["source_url"])}">{esc(data["source_url"])}</a></p>'
        f"<h2>Outbound destinations</h2><ul>{items}</ul>"
    )
    return 200, html.page("About", body, params["csrf"], params.get("message"))
