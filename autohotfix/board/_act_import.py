# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
"""`POST /act/import` (decision 0073). A placeholder until the import action lands: it answers
the same 404 page the flags-off path answers, so nothing observable is new."""

from __future__ import annotations

from autohotfix.board import html


def handle(ctx, session, form, now):
    from autohotfix.board import app

    return app._Resp(404, html.page("Not found", "<p>No such page.</p>", session.csrf))
